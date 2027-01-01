# `[SPEC-01]` Lemmarium v1.0.0 线协议与状态机完整规范

> **版本**：`v1.0.0-rc.17`（规范家族分部 01 · 方案 A2 纯经济底仓抗女巫 + 6 项共识瘦身 + `rc10` 对抗审计收口 + `rc11` 后量子密码学敏捷升级 [默认 `ML-DSA-44` / 兼容 `Ed25519`] + `rc12` 256-bit Binary SMT/JMT、通道 B 字节负载与双档 `export_profile` + `rc13` S2d 全球广域网低延迟块分发 + `rc14` `BlockHeader`（定长 16 字段 `≤ 512 B`）/ `BlockBody`（9 字段 `≤ 4 MiB - 16 KiB - 512 B`）分离 + `rc15` M3 真实 QUIC BBRv3 与 WSL2 `ip netns` 全球广域网压测收口 + `rc16` 独立拆分 [SPEC-05-RPC-AND-CLIENT.md](SPEC-05-RPC-AND-CLIENT.md) 锁定纯 `O(1)` 具名 JSON-RPC 2.0、WebSocket 与全量 `GoalBundle / StubBundle` 目录同步 + **`rc17` 零 ZK 轻量节点专属 `32 MiB` Sector DRG + Sloth-256 封存（`0x07` 归档封存叶、`0x32` 4 槽心跳承诺、单副本 `256 MiB` Pack 文件防 inode 爆炸与 `0x76` 16 KiB 抗空盘代理/同盘女巫抽检）**；完整保留 `0x03 PROOF_PATCH`）  
> **所属规范家族**：
> - 协议白皮书：[../docs/WHITEPAPER.md](../docs/WHITEPAPER.md)
> - **分部 01（本文）**：`SPEC-01-PROTOCOL.md`（线协议、Canonical CBOR、39 个类型标签 [10 交易动作 + 29 顶层线/广播帧]、17 签名域、8 阶段状态机与 4 棵状态 Merkle 树）
> - 分部 02：[SPEC-02-LEAN-VERIFIER.md](SPEC-02-LEAN-VERIFIER.md)（Lean 4 验证器、具名存根、题面匹配、纯证明补丁与防 RCE 沙盒）
> - 分部 03：[SPEC-03-SYNC-STORAGE-RPC.md](SPEC-03-SYNC-STORAGE-RPC.md)（P2P 同步、Archive DA、冷热存储引擎与共识状态快照）
> - 分部 04：[SPEC-04-OPS-GOVERNANCE.md](SPEC-04-OPS-GOVERNANCE.md)（经济参数表、LIP 无币治理、3-of-5 多签与创世/复活运维手册）
> - 分部 05：[SPEC-05-RPC-AND-CLIENT.md](SPEC-05-RPC-AND-CLIENT.md)（对外纯 `O(1)` 具名 JSON-RPC 2.0、WebSocket 订阅、`GoalBundle / StubBundle` 零信任目录同步、轻客户端验真与本地管理面隔离）
> - 配套向量：[spec-vectors/README.md](spec-vectors/README.md)（[golden_vectors.json](spec-vectors/golden_vectors.json)） · 形式化基准：[formal/README.md](formal/README.md) · 实证数据：[experiment.md](experiment.md)
>
> **适用范围**：`crates/lemmarium-protocol`、`crates/lemmarium-node`、`crates/lemmarium-cli`、`lemmarium-lean`、`lemmascan` 及所有三方客户端/内核（如适配版 `leck`）  
> **核心验收不变量与信任边界（解决 B05 / C05 / C07 · 方案 A2 零观测入册 · rc9 极简闭环）**：两个互不共享内存、未同时收看 Gossip 的独立诚实实现，仅从同一份 `genesis.json` + 伴随题池 + 终局块 + Archive 永久保留的全部 `TxExecutionRecord`（Confirm 与 Reject）出发，即可 100% 独立重验所有钱包授权（含 `0x11 NODE_BOND` 原子质押入册与 BLS PoP）、委员会签名、`≥ review_quorum` 复审证书、双签罚没与目标/经济状态转移，并逐字节算出完全一致的 4 棵状态根与下一块资格参数。对于不可离线重演的**瞬时网络/控制观测结论**（心跳/主动退网控制消息签名、每周期归档抽检结果 `passed_archive_nodes`、源码 DA 签收达标列表 `da_confirmed_txs`），离线重放明确信任由该块 `Q(W)` 真 BFT `FinalityCert` 背书的 `(BlockHeader, BlockBody)` 结论（注：节点入册已完全由带签名的链上 `0x11 NODE_BOND` 交易承载，零 IP 观测依赖；社会恢复 `recovery.toml` 属于公开链外信任切换，须随恢复包一并交付后加入节点，详见 §3.3 & `SPEC-04 §4.2`）。  
> **传输层架构**：采用 Rust **`iroh`**（纯 QUIC `noq/quinn` + **强制启用 QUIC BBR 拥塞控制** + `magic-sock` 打洞 + `iroh-gossip` 双隔离 Plumtree 主题）——统一使用**单一业务 ALPN `/lemmarium/wire/1`**（外加 `iroh-gossip` 自有 ALPN），每条新连接在 Stream 0 强制完成双向 `0x40 PEER_HELLO` 链/创世身份认证，后续所有控制、委员会、共识、S2d 块分片推拉（`0x79 / 0x7A`）与单跳同步流均复用同一已认证连接，彻底消灭跨 ALPN 连接割裂。

---

## 0. 基础原语、确定性 CBOR 编码、帧格式与域分隔签名规范

### 0.1 基础类型约定（密码学敏捷 · 默认 `ML-DSA-44 [FIPS 204]` + 可选兼容 `Ed25519`）
| 类型别名 | CBOR 表示 | 长度 / 范围约束 | 用途 |
| :--- | :--- | :--- | :--- |
| `Hash32` | `bstr` | 精确 `32 B` | SHA-256 摘要（`tx_cid` / `genesis_hash` / `source_cid` / `chunk_root` / `header_hash` / `body_hash` / Merkle 根） |
| `WalletId` | `Hash32` (`bstr`) | 精确 `32 B` | 钱包永久地址身份：`SHA256(CanonicalCBOR(["LMR_ADDR_V1", pk.alg_id, pk.pk_bytes]))`（**与具体签名算法彻底解耦**，未花费前不暴露公钥；绝不与 `NodeId` 混用） |
| `NodeId` | `Hash32` (`bstr`) | 精确 `32 B` | 节点永久共识身份：`SHA256(CanonicalCBOR(["LMR_NODE_ID_V1", pk.alg_id, pk.pk_bytes]))`（与 `iroh::EndpointId` 解耦，四棵 Merkle 状态树与投票表零 `1,312 B` 公钥膨胀） |
| `AuthPubKey` | `[u8, bstr]` | `alg_id=1`: `32 B` (`CBOR 36 B`)<br>`alg_id=2`: `1,312 B` (`CBOR 1,317 B`) | 带算法标签的签名公钥：`1 = ED25519`（可选兼容硬件钱包/交易所，可经未来 Track 2 LIP 设定落日高度）、**`2 = ML_DSA_44`（NIST FIPS 204，官方 CLI/节点/创世默认！）**；`3..=255` 预留给未来 LIP（如 `ML-DSA-65 / SLH-DSA`） |
| `AuthSig` | `[u8, bstr]` | `alg_id=1`: `64 B` (`CBOR 68 B`)<br>`alg_id=2`: `2,420 B` (`CBOR 2,425 B`) | 带算法标签的签名：`alg_id` 须严格等于对应 `AuthPubKey.alg_id`；`alg_id = 1` 强制 `Ed25519::verify_strict`；**`alg_id = 2` 强制纯 FIPS 204 `ML-DSA-44`（空上下文 `ctx = b""`）对 32 B `SignDigest` 验签** |
| `SeedPubKey` | `[u8, bstr]` | V1 `seed_alg_id=1`: `48 B` (`CBOR 52 B`) | 带算法标签的唯一随机数公钥（V1 `1 = BLS12_381` G1 压缩公钥，入册校验子群与非无穷远点；预留 `seed_alg_id = 2` 供未来 LIP 升级格基/后量子 VRF） |
| `SeedReveal` | `[u8, bstr]` | V1 `seed_alg_id=1`: `96 B` (`CBOR 100 B`) | 带算法标签的唯一随机数揭示（V1 `1 = BLS12_381` G2 压缩唯一签名，DST = `"BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_"`，仅用于 `proposer_bls_reveal` 与入册 PoP，不托管资金） |
| `Lemma` | `uint` (`u64`) | `0 ..= 2^64 - 1` | 最小代币计价单位（`1 QED = 1_000_000_000 lemma`；内部加乘累计强制使用 `u128` 检查溢出后再窄化） |
| `Bps` | `uint` (`u16`) | `0 ..= 10_000` | 基点权重（`10_000 bps = 100%`） |
| `Network` | `uint` (`u8`) | `1 = MAINNET`, `2 = TESTNET`, `3 = DEVNET` | 1 字节网络类型（**`MAINNET` 与 `TESTNET` 共享 100% 同一条生产代码路径**：硬编码禁用 `0xF0`、禁 `devnet_overrides`、强锁 `MIN_GENESIS_NODES = 4`；`DEVNET` 开放测试领水与可选覆写） |
| `UnixSec` | `uint` (`u64`) | UTC 秒级时间戳 | 仅作本地 TTL 与展示参考；共识终局与超时判定统一以 `block_height` 及受约束块时间戳为准 |

### 0.2 确定性 `Canonical CBOR` 编码硬规则（RFC 8949 §4.2.1 · 逐字节唯一）
所有参与哈希、签名、Merkle 叶子与线传输的对象必须遵守以下刚性编码契约（消除一切语言序列化器自由发挥）：
1. **结构体统一编码为定长 CBOR 数组（Tuple）**：严格按本文档各表自上而下的字段顺序编码，**绝不使用文本键 Map**（既省 35%~45% 带宽，又彻底消除字段键排序歧义）。
2. **仅显式字典字段使用 CBOR Map**（如 `deps_lock: BTreeMap<String, Hash32>`）：键严格按 **RFC 8949 §4.2.1 确定性编码字节序**排序（对于最短编码 UTF-8 文本键，等价于先按 UTF-8 字节长度升序、同长度按字节字典序，**禁止直接依赖普通字符串字典序遍历**）。所有规范中标注为“升序去重”的数组/集合（如 `attestations`、`used_dep_cids`、`transitive_axioms`、`offending_nodes`、`passed_archive_nodes`、`supported_features`），统一按**原始字节字典序（UTF-8 / 原始 `bstr` 字节 / 整数升序）严格升序且禁止重复**。
3. **可选值与枚举**：
   - `Option<T>`：`None` 编码为 CBOR `null` (`0xf6`)，`Some(v)` 直接编码为 `v`；
   - 带标签枚举统一编码为定长数组 `[u8_discriminant, field_1, ...]`（注意 RFC 8949 中整数 `0..23` 占 1 字节，`24..255` 占 2 字节，如 `0x20` 编码为 `18 20`、`0xF0` 编码为 `18 f0`）。
4. **严格解码与反 DoS**：
   - 必须采用最短整数编码、定长数组/Map/字节串、合法 UTF-8，**全局禁用浮点数、不定长流、重复键、未知枚举值、尾随垃圾字节与线层/状态层 CBOR 嵌套深度 `> 16`**（注：Lean 4 内核内部 `Expr` 的 `type_hash` 计算采用 `SPEC-02 §4` 定义的专用前序扁平字节流，不受线层 16 层深限制，支持任意多参数定理与 32 子题桥接，解决 `L02`）；
   - **JSON / HTTP RPC 互操作约定**：`u64` / `Lemma` 在 HTTP JSON 中一律编码为**无前导零十进制字符串**（`"0"` 除外，防 RFC 8259 / JS `2^53 - 1` 精度丢失），二进制字节串统一使用小写无前缀 hex（`Hash32` / 公钥 / 签名）或标准带填充 Base64（`*_zstd`），严格拒绝未知字段、重复键与浮点数，解码回 CBOR 前强制边界校验。
5. **流式 Zstd 统一硬规则（RFC 8878 §3）**：
   - 仅允许单一无字典标准 Zstd 帧（禁用多帧拼接、禁用 Skippable Frame、禁用尾随字节、解压窗口 `≤ 512 KiB`）；接收端按目标角色解压硬顶流式解码，超限立即中止并丢弃。
   - **压缩级别解耦**：共识哈希（`cid / chunk_root / stub_cid`）、存储费（`F_storage`）与 `Stub ≤ 64 KiB` 均严格锚定解压后规范原文，**绝不强制全网统一 Zstd 压缩 level**（防跨库/跨版本字节差异引发硬分叉）；工程默认推荐 `level = 3`，提交大文件超入口 `64 KiB` 时允许客户端本地自动提档（如 `level = 9..19`）重压后发送。

### 0.3 `iroh` QUIC 单一业务 ALPN 帧封装与 `iroh-gossip` 全局广播
- **单一业务 ALPN `/lemmarium/wire/1`**：
  - 每条双向流（`open_bi`）承载单次请求/投递及其回复，帧格式统一为：
    ```text
    Frame = u32_be(body_len) || u8(msg_tag) || CanonicalCBOR(payload)
    ```
    其中 **`body_len = 1 + len(CanonicalCBOR(payload))`**（严格包含 `msg_tag` 本身，不含 4 字节长度头）。
  - 接收端读取 `body_len` 与 `msg_tag` 后**先查该 `msg_tag` 的 `MAX_FRAME_BYTES` 硬顶再分配内存**，超限或未完成 `0x40 PEER_HELLO` 握手（Stream 0 除外）立即断连；
  - **统一流响应状态码与前缀规则（解决 `N01`）**：全协议统一 1 字节传输状态码 `0x00 = OK`、`0x01 = NOT_FOUND`、`0x02 = INVALID_MSG`、`0x03 = BUSY_OR_FULL`、`0x04 = VERSION_OR_CHAIN_MISMATCH`。
    - 单向投递流（`0x31..0x32`, `0x50 / 0x51 / 0x53 / 0x55 / 0x56`, `0x60..0x64 / 0x66`, `0x76`, 异步 `0x78`, `0x79 BLOCK_SHARD_PUSH`, `0x7A(mode=1 HAVE)`）仅回写 1 字节状态码（`0x00..0x04`）即关闭写半部——**该状态码仅表示单机传输层已接收或拒收，绝不构成链上确认或扣款凭证，且 `0x03 BUSY_OR_FULL` 绝不触发罚没**；
    - 请求/回执型流（`0x65→0x61`, `0x70→0x71`, `0x72→0x73`, `0x74→0x75`, `0x77→0x78`, `0x7A(mode=2 WANT_SHARD)→0x79`）回复首字节**固定为 1 字节状态码**：仅当首字节为 `0x00` 时，紧随其后写 1 个标准响应帧 `u32_be(body_len) || u8(resp_tag) || CanonicalCBOR(payload)`（`body_len` 不含前导 `0x00`），若为 `0x01..0x04` 则立即结束流且无后续字节，单流严格仅回包一次；**唯一例外（解决 `N03`）**：当非归档见证人（`is_archive == false`）收到针对 `0x02 PROOF_CHALLENGE`（`role = 5`）的 `0x77 DA_PUSH_SOURCE` 证据直推时，校验通过后仅回写**单字节 `0x00` 即关闭写半部**（绝不伪造归档 `0x78` 帧），归档节点（`is_archive == true`）照常回写 `0x00 || Frame(0x78)` 作为证据可拉取回执；
    - `0x40 PEER_HELLO`（Stream 0 握手）双向直接对称互发 `Frame(0x40)`，不加额外状态前缀；不匹配直接关闭连接；
  - **统一连接、QUIC BBR 与本地直连/Geo-RTT 防日食约束（`rc13` S2d）**：所有活跃共识节点递交 `0x32 NODE_HEARTBEAT` 时须具备端到端 QUIC 直连能力（`Connection::paths()` 存在并优先走 `Direct(SocketAddr)`；若业务期退化为纯中继，给 `30s` 重打洞宽限后降速/断连，严禁纯中继节点长期白嫖中继流量）；传输层**强制启用 QUIC BBR 拥塞控制**（抵御 `2%–5%` 跨洲丢包与 `500–1,000 ms` RTT 下的 CUBIC 吞吐塌方）；**Geo-RTT 感知选邻与 `/16`/ASN 多样性仅作为本地 P2P 出站策略（详见 `SPEC-03 §1`），绝不进入区块、状态树或共识抽签**。
- **`iroh-gossip` 双隔离全局广播主题（`rc13` S2d · 取代单一大消息 `4 MiB` 主题）**：
  - 经 `m2-gossip-bench`（16 节点真实 QUIC 限速与 3,000 节点严苛全球网推演，详见 `experiment.md §9`）证伪单 `4 MiB` Gossip 方案（`iroh-gossip 0.103.0` 单对端队列 `max(1 MiB, 8 × max_msg) = 32 MiB/peer = 160 MiB/node`、无应用转发前校验钩子且轮换提议人下 Plumtree 放大达 `2.7×–3.3×`），协议将广播拆分为两条物理域隔离的小包主题：
    1. **交易快路径主题 `TopicId_tx = SHA256(CanonicalCBOR(["LMR_GOSSIP_TX_V1", network, genesis_hash]))`**（Lane 1）：配置 `max_message_size = 262_144 + 1_024`（`263,168 B`，每对端队列 `~2 MiB`），仅承载 **`0x80 COMMITTEE_CONFIRM`（`≤ 256 KiB`）** 与 **`0x81 COMMITTEE_REJECT`（`≤ 64 KiB`）**；
    2. **终局块轻公告主题 `TopicId_blk = SHA256(CanonicalCBOR(["LMR_GOSSIP_BLK_V1", network, genesis_hash]))`**（Lane 0）：配置 `max_message_size = 32_768 + 1_024`（`33,792 B`，每对端队列锁定 **`1 MiB` = `5 MiB/node`**，较 `4 MiB` 主题降内存 `32×`，且同时兼容内嵌 `433–457 B` `BlockHeader`、`≤ 2 KiB` 内联小块体与未来 `W = 7/10` 扩席），仅承载 **`0x82 BLOCK_FINALIZED_ANNOUNCE`（`≤ 32 KiB`，典型 `W = 5` `ML-DSA-44` 约 `13–15.9 KiB`）**；实际 `BlockBody` 主体（`> 2 KiB` 时）通过 `/lemmarium/wire/1` 的 **`0x79 / 0x7A`** 以 `16+4` Cauchy RS-FEC 条带 0.5-RTT 推拉扩散；
  - **非阻塞消费与 `Event::Lagged` 硬约束**：双主题均强制配置 **`JoinOptions::subscription_capacity >= 2048`**（叠加内部 `256` 槽共 `≥ 2,304` 缓冲），且严禁在 `GossipReceiver::next()` 循环内执行验签/解压/SQLite 写入，必须零阻塞投递至有界异步工作池；
  - **接收后强验签边界与统一法定人数（解决 `C04`）**：鉴于 `iroh-gossip` Plumtree 在派发 `Event::Received` 前即执行热路径转发，安全边界由小消息硬顶（`32 KiB / 256 KiB`）+ 应用层**先验签再入池/再拉取/再推片**共同保障——接收任意 `0x80 / 0x81 / 0x82` 后必须调用唯一函数 `required_votes(network, roster_snapshot, H, tx_header_or_block, attempt)` 校验门限（`0x82` 额外校验 `announce_signer_id ∈ witnesses(h)` 及 `LMR_BLOCK_ANNOUNCE_V1` 签名），严禁对未验签 `0x82` 发起 `0x79 / 0x7A` 分片存储或拉取！若本机缺少该高度的历史快照，**先限量暂存并触发 `0x74 WANT_BLOCK` 补拉，绝不因本地落后而误拉黑诚实转发者**；收到 `Event::Lagged` 时自动触发尾部块同步补齐。

### 0.4 域分隔签名与哈希统一公式（零歧义、零双份上下文）
所有签名摘要、盲承诺与抽签哈希统一对 **`Canonical CBOR` 定长数组**算 `SHA-256`（链上下文 `network`、`genesis_hash` 仅在最外层元组出现一次，内层签名体不再重复嵌套）：
```text
SignDigest = SHA256(CanonicalCBOR([
    domain_tag,       // ASCII 域分隔标签
    network,          // 1 B 网络枚举 (1=MAINNET | 2=TESTNET | 3=DEVNET)
    genesis_hash,     // 32 B 创世哈希
    unsigned_body     // 剥离 sig（及已在上层出现的链上下文）的规范结构数组
]))
```
| `domain_tag` | 签名私钥 | 签名的 `unsigned_body` 精确定义 |
| :--- | :--- | :--- |
| `"LMR_TX_HEADER_V1"` | 钱包私钥 (`sender`) | `[version, sender, sender_pubkey_opt, seq_num, block_ref, payload_head]`（6 槽投影，`tx_cid == SignDigest`；首花填 `Some(AuthPubKey)` 写入 `0x31` 缓存后，后续交易填 `null` 省 `1,317 B`，零头延展性） |
| `"LMR_NODE_REG_V1"` | 节点共识私钥 (`node_id`) | `[sender, node_id, auth_pubkey, seed_pubkey, reward_wallet, is_archive, kernel_stack, supported_foundations_sorted, supported_features_sorted]`（9 槽；`0x11 NODE_BOND` 首次入册绑定出资钱包、`ML-DSA-44/Ed25519` 共识公钥与随机公钥防抢跑劫持；测速为纯本地启动自检） |
| `"LMR_BLS_POP_V1"` | 节点随机私钥 (`seed_pubkey`) | `[node_id, seed_pubkey]`（`0x11 NODE_BOND` 首次入册 `SeedPubKey` 持有权证明 PoP，防 rogue-key 攻击） |
| `"LMR_PEER_HELLO_V1"` | 节点共识私钥 (`node_id`) | `[node_id, iroh_endpoint_id, handshake_nonce]`（`0x40 PEER_HELLO` 将 `iroh` QUIC 传输层 `EndpointId` 密码学绑定至可插拔后量子共识 `NodeId`，彻底解耦传输与共识密钥） |
| `"LMR_NODE_CTRL_V1"` | 节点私钥 (`node_id`) | `[version, node_id, block_ref, control]` |
| `"LMR_COMMIT_V1"` | Checker 节点私钥 | `[tx_cid, attempt, checker_node_id, commit_hash]` |
| `"LMR_REVEAL_V1"` | Checker 节点私钥 | `[tx_cid, attempt, outcome_hash, checker_node_id, nonce, heartbeats_raw]` |
| `"LMR_REVIEW_VOTE_V1"` | 复审节点私钥 | `[case_id, reviewer_node_id, ruling_hash]` |
| `"LMR_WHISTLEBLOWER_V1"` | 双签举报节点私钥 | `[witness_id, block_height, round, step, whistleblower_node_id]`（`0x66 DOUBLE_SIGN_REPORT` 直签防打包人劫持双签 50% 举报赏金，解决 D05） |
| `"LMR_GENESIS_READY_V1"` | 创世种子节点私钥 | `[seed_node_id]` |
| `"LMR_BLOCK_PROPOSE_V1"` | 提议见证人私钥 | `[block_height, round, sender_id, header_hash, locked_qc_hash]`（`header_hash = SHA256(CanonicalCBOR(header))`；`locked_qc_hash` 在 `locked_qc == None` 时为 `null`，非空时为 `SHA256(CanonicalCBOR(locked_qc))`） |
| `"LMR_PREVOTE_V1"` | 见证人节点私钥 | `[block_height, round, header_hash_opt, witness_id]`（`null` 表示超时 `NIL` 票） |
| `"LMR_PRECOMMIT_V1"` | 见证人节点私钥 | `[block_height, round, header_hash_opt, witness_id]`（`null` 表示 `NIL` 票） |
| `"LMR_BLS_SEED_V1"` | 原提议人 BLS 私钥 | `[block_height, prev_block_seed]`（输出唯一 `proposer_bls_reveal`，写入不可变 `BlockHeader`） |
| `"LMR_DA_RECEIPT_V1"` | 归档节点私钥 | `[tx_cid, manifest_hash, archive_node_id]`（`manifest_hash = SHA256(CanonicalCBOR(tx_header.content_manifest))`，单张签收单原子覆盖该交易全部附件，解决 H03） |
| `"LMR_AUDIT_PROOF_V1"` | 归档节点私钥 | `[block_height, archive_node_id, target_tx_cid, blob_index, content_role, chunk_index, chunk_hash, seal_proof_hash_opt]`（`rc17` 新增第 8 槽 `seal_proof_hash_opt = seal_proof_opt.map(p -> SHA256(CanonicalCBOR(p)))`，将 `SealAuditProof` 密码学绑定至归档节点签名；含 `blob_index: u16` 唯一定位多子题与案卷，解决 `C12`） |
| `"LMR_BLOCK_ANNOUNCE_V1"` | 当块见证人私钥 (`announce_signer_id ∈ witnesses(h)`) | `[block_height, header_hash, body_cbor_len, fec_scheme, shard_hashes]`（`rc13/rc14` S2d 传输层防毒化签名：仅绑定 `0x82` `BlockBody` RS-FEC 分片清单，绝不耦合进链上 `FinalityCert` 或历史 `Block`） |

> *(注：非签名承诺与派生哈希如 `LMR_GOAL_COMMIT_V1`、`LMR_COMMITTEE_COMMIT_V1`、`LMR_VERDICT_V1`、`LMR_NEXT_SEED_V1`、`LMR_CASE_V1`、`LMR_ROUTE_V1`、`LMR_CLAIM_V1`、`LMR_PAYOUT_V1`、`LMR_AUDIT_DRAW_V1`、`LMR_SEAL_DRG_V1`、`LMR_SEAL_MASK_V1`、`LMR_RECOVERY_V1` 均严格按各自章节写明的精确元组或定长字节流求 `SHA256(...)`，不再外包 `SignDigest`。发生社会恢复 `recovery.toml` 时，`block_height ≥ halt_block + 1` 的所有 `SignDigest` 以 `recovery_hash` 替代最外层 `genesis_hash` 域上下文，详见 §3.3 与 `SPEC-04 §4.2`。)*

### 0.5 `4 KiB` 分片内容清单（`ContentBlobRef`）、静态二叉树与 256-bit Binary SMT / JMT 状态树
1. **任意大内容对象（源码 / 题面 / 桥接 / 证据）统一以 `ContentBlobRef` 承诺**：
   - `ContentBlobRef = [role: u8, cid: Hash32, raw_bytes: u32, chunk_root: Hash32]`；
   - `role` 枚举：`1 = PROOF_SOURCE`, `2 = GOAL_STATEMENT`, `3 = DECOMPOSE_BRIDGE`, `4 = SUBGOAL_STATEMENT`, `5 = CHALLENGE_EVIDENCE`, `6 = PATCH_SOURCE`；
   - `cid = SHA256(raw_canonical_bytes)`（与 Zstd 压缩级别彻底解耦！不同压缩级别产生完全相同的 `tx_cid` 与 `cid`）；
   - **`chunk_root`（静态小列表扁平二叉树，支持热见证人 0.01 ms 无全件验证归档切片）**：要求所有非空 `ContentBlobRef` 满足 `raw_bytes >= 1`（彻底消除空文件 0 分片取模歧义，解决 H03），将 `raw_canonical_bytes` 按 `4,096 B`（`4 KiB`）切片（分片数 `num_chunks = ceil(raw_bytes / 4096) ≥ 1`，最大 `256 KiB` 仅 64 片，树深 `≤ 6`），叶子哈希为 `chunk_hash(i) = SHA256(0x00 || u32_be(i) || chunk_bytes_i)`，按下方**静态有界列表规范二叉树**求根（单叶直接返回 `chunk_hash(0)`，无多余兄弟）。
2. **静态有界列表规范二叉树（仅用于静态清单：`chunk_root`、`files_merkle_root`、`genesis_goals_merkle_root`）**：
   - **空树根**：`EMPTY_TREE_ROOT = SHA256("LMR_EMPTY_TREE_V1")`；
   - **静态键值清单叶子哈希**（如 `files_merkle_root`、`genesis_goals_merkle_root`）：按 `key_bytes` 原始字节字典序升序排列，叶子哈希为 `SHA256(0x00 || CanonicalCBOR([bstr(key_bytes), bstr(CanonicalCBOR(value_tuple))]))`；
   - **逐层归约**：每层从左到右两两配对 `SHA256(0x01 || left || right)`；若本层节点数为奇数，末尾节点**不复制**，直接原样升入下一层（消除偶数复制二义性攻击）。
3. **动态 4 棵状态树：规范 256-bit 路径压缩稀疏 Merkle 树（Binary SMT / JMT · 消除大网每块 `O(N)` 全量重算死穴）**：
   - **适用范围**：全部 4 棵动态状态根（`roster_merkle_root`、`stubs_merkle_root`、`goals_state_merkle_root`、`gas_state_merkle_root`），支持千万级叶子下每块更新 `k` 笔仅 **`O(k log N)`** 次 SHA-256（`< 5 ms`），且树根对插入/删除/遍历顺序 100% 不变；
   - **空树与空子树占位哈希**：全局唯一 `EMPTY_TREE_ROOT = SHA256("LMR_EMPTY_TREE_V1")`（首字节 `0x4c...` 与叶子 `0x00`、内节点 `0x01` 天然域隔离）；
   - **键路径与叶子哈希**：对任意状态叶 `(key_bytes, value_tuple)`，令 `key_hash = SHA256(key_bytes)`（32 B = 256 bit，按 MSB-first 取路径位：深度 `d ∈ 0..=255` 的分支位为 `bit(key_hash, d) = (key_hash[d >> 3] >> (7 - (d & 7))) & 1`，`0 = LEFT`、`1 = RIGHT`），`val_hash = SHA256(CanonicalCBOR(value_tuple))`，叶子哈希为固定 65 B 输入的 **`leaf_hash = SHA256(0x00 || key_hash || val_hash)`**；
   - **路径压缩递归根定义 `jmt_root(S, d)`**（给定无重复 `key_hash` 的条目集合 `S` 与深度 `d ∈ 0..=256`）：
     1. `|S| == 0`：返回 `EMPTY_TREE_ROOT`；
     2. `|S| == 1`（唯一条目 `(kh, vh)`）：**路径压缩直接停止**，返回 `SHA256(0x00 || kh || vh)`；
     3. `|S| ≥ 2`：按 `bit(kh, d)` 划分为左集 `S_0`（位 `0`）与右集 `S_1`（位 `1`），递归算 `left = jmt_root(S_0, d + 1)`、`right = jmt_root(S_1, d + 1)`，返回 **`SHA256(0x01 || left || right)`**。
   - **单路径存在 / 不存在证明 `SmtProof`**（彻底取代 4 分支左右邻叶证明，详见 `SPEC-05 §5`）：`[leaf_opt: Option<[Hash32, Hash32]>, siblings_top_down: Vec<Hash32>]`（深度 `depth = siblings.len() ≤ 256`，无需显式方向位，由 `bit(target_key_hash, i)` 唯一决定左右）。

---

## 1. 通道一：可分离签名交易头 `TxHeader` + 附件 `TxEnvelope`（Tag `0x01..0x2F, 0xF0`）

> **核心升级（一次打穿 P0-03 / P0-04 / P0-05 / P1-02 / B01）**：
> 钱包只签署轻量的 **`TxHeader`（`Ed25519` ~250 B / `ML-DSA-44` 缓存公钥 ~2.56 KiB，上限 `≤ 16 KiB`）**，不再直接对 Zstd 压缩密文签名！
> - `header.tx_cid` 与 `header.content_manifest` 均为**逻辑派生访问器**（不增加 9 槽 `TxHeader` 编码字段）：`header.tx_cid == SignDigest("LMR_TX_HEADER_V1", network, active_chain_hash, unsigned_header)`，`header.content_manifest` 按动作类型读取 `payload_head` 内嵌清单（纯账本动作返 `[]`）；
> - 提交编译类交易时，客户端发送 **`TxEnvelope = [header, blobs]`**（`blobs: Vec<CompressedBlob>`，按 `header.content_manifest` 顺序对应）；
> - 核验通过或确定性驳回后，**即使丢弃失败 `.lean` 原始源码，仅凭 `TxHeader + CommitteeOutcomeCert` 即可永久 100% 独立验证钱包扣费授权与结构化结论**；恢复 `PASS` 交易的公开 Stub 与题面原文则同步由永久 `TxExecutionRecord` 的 `stub_lean_zstd` / `goal_statements_zstd`（§4.1）提供！
> - **单一全账户 `u64` 64 并发滑窗（彻底移除双序号域 `seq_domain`）**：全 10 类交易共享同一 `base_seq + bitmap: u64` 滑动窗口（支持 64 笔乱序并发在途——慢编译交易排队期间，快转账/赞助/承诺/入册天然直接越过其序号先行入块，零队头阻塞，并发度提升 `4×` 且状态叶为含公钥缓存的 4 槽）。

### 1.0 外层 `TxHeader`（9 槽钱包签名对象）与 `TxEnvelope`（含附件投递包）
| 结构 | 字段 | 类型 | 约束 / 说明 |
| :--- | :--- | :--- | :--- |
| **`TxHeader`** | `version` | `u8` | 固定 `1` |
| | `network` | `Network` | `1 = MAINNET`, `2 = TESTNET`, `3 = DEVNET`（用于离线展示，必须与签名上下文一致） |
| | `chain_context_hash` | `Hash32` | 活跃链域上下文哈希（未发生社会恢复时恒等于 `genesis_hash`；发生 `recovery.toml` 后为对应 `recovery_hash`，必须与 `SignDigest` 最外层域上下文逐字节一致；`BlockHeader.genesis_hash` 与 `StateSnapshotManifest.genesis_hash` 恒保留原始创世哈希） |
| | `sender` | `WalletId` | 发起钱包 `32 B` 地址身份（`SHA256(CanonicalCBOR(["LMR_ADDR_V1", alg_id, pk_bytes]))`） |
| | `sender_pubkey_opt` | `Option<AuthPubKey>` | **首花公钥披露 + `0x31` 缓存复用（每笔后续交易直省 `1,317 B`！）**：若 `0x31[sender].auth_pubkey_opt == None`（钱包首次花费），必须填 `Some(pk)` 且满足 `derive_wallet_id(pk) == sender`（首次上链结算永久写入 `0x31`）；若 `0x31[sender].auth_pubkey_opt == Some(cached_pk)`，推荐填 `null`（也兼容同窗首花并发中填 `Some(pk)` 且 `pk == cached_pk`），严禁不匹配公钥 |
| | `seq_num` | `u64` | **全账户统一连续前缀 + 64 槽滑窗已消费位图（`bitmap: u64`）**：要求 `seq_num ∈ [base_seq + 1, base_seq + 64]` 且第 `seq_num - base_seq - 1` 位为 `0`；仅当 `base_seq + 1` 被链上消费时连续推进 `base_seq` 并右移位图，绝不因乱序或本地 TTL 跳过未消费缺口，天然避免编译与直通账本队头阻塞 |
| | `block_ref` | `u64` | 提交时锚定的**最新已终局块高度** `H`（锁定抽签快照 `Roster[H]`、`block_seed[H]` 与计费 `base_rate[H]`；**共识入块合法性 100% 由确定性块高窗口 `block_height ∈ [H + 1, H + params.tx_inclusion_window_blocks]` 决定** [主网 V1 统一 `15` 块 = 15m，兜住 5m 大原子题 + 2.04× 压线机 + 扩池重算]；本地 RPC/Checker 排队 TTL 移至纯本地调度，不再纳入签名头） |
| | `payload_head` | `(u8, PayloadHead)` | CBOR 数组 `[tag, head_tuple]`，含该动作重放所需的全部结构化参数与 `content_manifest` |
| | `sig` | `AuthSig` | `sender` 使用 `ML-DSA-44`（默认）或 `Ed25519` 对 `LMR_TX_HEADER_V1` 的带标签签名 |
| **`TxEnvelope`** | `header` | `TxHeader` | 带钱包签名的可分离轻头 |
| | `blobs` | `Vec<Bytes>` | 与 `payload_head.content_manifest` 一一对应的 Zstd 压缩内容列表（`0x10 / 0x21 / 0x23 / 0xF0` 恒为 `[]`；`0x02 PROOF_CHALLENGE` 在 `0x64` 仅转 `TxHeader`，若有 `role=5` 证据附件则另推归档与见证人；校验方流式解压核对 `SHA256 == cid`、`len == raw_bytes`、`chunk_root` 后方可受理） |

> **全协议统一帧与载荷字节预算（纯 2 的次幂对齐 + 最坏 100% `ML-DSA-44` 数学可证永不撞墙，解决 B06）**：
> - **`TxHeader` 硬顶 `≤ 16 KiB`**（`16,384 B`；最坏顶格 `deps_lock ≤ 8 KiB` + `ML-DSA-44` 公钥 `1,317 B` + 签名 `2,425 B` + 元数据 `~1.2 KiB` = `~13.1 KiB ≤ 16 KiB`；缓存公钥后纯转账典型仅 `~2.56 KiB`）；
> - **`TxEnvelope` 硬顶 `≤ 128 KiB`**（`131,072 B`；`0x50 COMMITTEE_PROPOSE` 与 `0x77 DA_PUSH_SOURCE` 帧顶统一为 **`256 KiB`**）；
> - 由此可严格证明：任意被受理的合法 `TxHeader` 即使全员使用 `ML-DSA-44` 且扩池至最坏 `9` 签，其 `0x81 COMMITTEE_REJECT`（顶 **`64 KiB`**，最坏 9 签实测 **`~41.2 KiB`**）100% 装得下；任意合法 `0x53 COMMITTEE_REVEAL`（顶 **`64 KiB`**，公共结论 `CommitteeOutcome ≤ 32 KiB` + 1 份 `ML-DSA-44` 签名 `2.5 KiB` = `~35.3 KiB`）与 `0x80 COMMITTEE_CONFIRM`（顶 **`256 KiB`**，规范解压原文 `Stub.lean ≤ 64 KiB` / 压缩帧 `≤ 64 KiB + 512 B` + 最坏 9 份 `ML-DSA-44` 签名 `22.5 KiB`，总计 **`~138 KiB ≤ 256 KiB`**）100% 装得下！若某笔合法输入在 Lean 导出后超过 `32 KiB`（`32,768 B`）结论上限或 `65,536 B` 解压 Stub 上限，委员会统一签发确定性驳回 `reject_kind = 4 (SYNTAX_OR_CANONICAL_ERROR)`（空 `exported_decls`、`stub_cid = null`），绝不截断字段或卡死广播。

### 1.1 `0x01 PROOF_SUBMIT`（提交证明 / 可选闭合目标）
| 字段 | 类型 | 硬约束 / 校验规则 |
| :--- | :--- | :--- |
| `module_name` | `String` | 总长 `1..=256 B`；`.` 分隔 `1..=12` 段，每段匹配 `[A-Za-z][A-Za-z0-9_]{0,63}`；Append-Only **全局全限定名唯一**（`0x12/0x13` 永久名锁，撤销不释放，跨底座移植须新命名或受控版本关联，详见 §6.4）；**钱包专属防抢注命名空间（同时覆盖模块锁 `0x12` 与导出声明锁 `0x13`，解决 `L05`）**：① 凡 `module_name` 首段以 `U_` 开头者，须严格满足至少 `2` 段且首段为 `U_<hex_lower(sender[0..8])>`（16 位小写十六进制，64-bit `WalletId` 地址前缀），**且该笔 `0x01` 导出的全部公开声明 `exported_decls` 的 Lean `Name` 根段均须等于同一 `U_<hex_lower(sender[0..8])>`**；② 凡任何 `0x01` 导出的公开声明其 Lean `Name` 根段以 `U_` 开头者，亦强制须等于 `U_<hex_lower(sender[0..8])>`（格式错误 RPC 返 `400`，他人专属前缀 RPC 返 `403` / 共识返 `reject_kind = 4`，已占名返 `409`；`0x03 PROOF_PATCH` 继承原 `0x01` 的 `0x12/0x13` 锁，不受 `sender` 前缀限制；`0x20/0x22` 的沙盒名 `GoalStatement / Subgoal_i / Bridge` 不进入 `exported_decls` 亦不写 `0x12/0x13`） |
| `foundation` | `String` | `1..=32 B`（如 `"mathlib-v4.36.0"`），须为当前活跃底座 |
| `compute_units` | `u16` | `1 ..= params.max_tx_cu`（主网 V1 统一单一上限 **`300`** [6,000,000 maxHeartbeats ≈ 参考机 5m]，零双档协议复杂度，声明即实付不退费） |
| `priority_tip_lemma` | `Lemma` | **每 CU** 加急小费（`u64`，总小费 = `compute_units × priority_tip_lemma`） |
| `deps_lock` | `BTreeMap<String, Hash32>` | **`≤ 128` 项、CBOR 编码 `≤ 8 KiB`**；锁定可读模块名到已终局（或同块前置已认证）上游 `tx_cid`（**硬约束**：每项 `dep_cid` 必须指向 **`0x11[dep_cid].tx_kind == 0x01`** 的根证明交易，严禁直接引用 `0x03` 补丁 CID 或 `0x20 / 0x22`！） |
| `tags` | `Vec<String>` | `≤ 8` 项、每项 `≤ 32 B`，仅作 LemmaScan 检索展示 |
| `goal_close` | `Option<GoalCloseSpec>` | `None` 或 **`[goal_id: String, reopen_epoch: u32, target_decl: String, commit_salt: Option<Hash32>]`**（单笔交易至多显式直接闭合 1 个目标，绑定当前 `reopen_epoch` 代次防跨轮重放，解决 B11）；若携带 `commit_salt`，校验方现算 `commit_hash = SHA256(CanonicalCBOR(["LMR_GOAL_COMMIT_V1", network, genesis_hash, sender, goal_id, reopen_epoch, source_cid, commit_salt]))` 命中历史承诺 |
| `content_manifest` | `Vec<ContentBlobRef>` | 精确 `1` 项：`role = 1 (PROOF_SOURCE)`；压缩 `≤ 64 KiB`、解压 `1..=262_144 B`（`256 KiB`）、顶层声明 **`≤ 128`**、规范化无注释/CRLF/连续空行 |

### 1.2 `0x02 PROOF_CHALLENGE`（全网唯一事后挑战 / 恶意拒单追责入口 · 直通阶段 2 立案 + 独立复审，V1 `(5, 4)`）
| 字段 | 类型 | 硬约束 / 校验规则 |
| :--- | :--- | :--- |
| `challenge_kind` | `u8` | `1 = ARCHIVE_REPLAY_FAIL`（重放已确认 `0x11` 失败或非法公理）, `2 = STUB_EXPORT_MISMATCH`（Stub 与内核签名不符）, `3 = KERNEL_SOUNDNESS_FAIL`（内核缺陷最小复现）, `4 = CONTRADICTION_PROOF`（独立证出 `L_target → False`）, **`5 = FALSE_REJECT_PROOF`**（针对 `0x15` 恶意串谋拒单 [`reject_kind ∈ {1..5}`，严禁挑战 `reject_kind = 6` 资源超限或已平反 `reject_kind = 0`]：附带原被拒交易完整规范附件作 `1..=33` 项 `role = 5` 证据，逐项核对 `SHA256 == target_tx.content_manifest[i].cid` 并由独立复审庭重跑确认实际应 `PASS`，实锤后 100% 罚没串谋拒单者并将 `0x15.reject_kind` 永久置 `0 (REVOKED_FALSE_REJECT)` 防重；受害者用新 `seq_num` 重提并由 `50%` 罚没赏金超额补偿！） |
| `target_tx_cid` | `Hash32` | 被挑战的 `0x11`（`PROOF_SUBMIT / GOAL_DECOMPOSE / PROOF_PATCH`）或 `0x15`（`challenge_kind == 5` 时限 `reject_kind ∈ {1..5}`）交易 CID |
| `foundation` | `String` | `challenge_kind ∈ {1, 2, 5}` 必须严格等于原交易底座；`{3, 4}` 可为同代安全补丁底座 |
| `max_bond_lemma` | `Lemma` | **最高愿付挑战押金上限**（阶段 2 按被挑战交易声明算力与块前棘轮实算并实扣 **`required_challenge_bond = max(params.challenge_min_bond_lemma [10 QED], u128(params.challenge_cu_multiplier [14]) × u128(target_tx.cu_declared) × u128(S[h-1].0x30.ema_base_rate))`**；常态 `r_min = 0.001` 下 `1..=300 CU` 均落于 `10 QED` 底线，高拥堵/币价大跌抬升 `ema_base_rate` 时按被挑战算力精准覆盖 `5` 名复审算力并预留未来 LIP 升至 `7` 人的满额余量；须满足 `max_bond_lemma ≥ required_challenge_bond`；`UPHELD_COMMITTEE_LIE` 与 `UPHELD_KERNEL_OR_EXPORT_BUG` 全额原路退还 `case.bond_lemma`，仅 `DISMISSED` 100% 没收：`reviewers_pool = floor(case.bond_lemma / 2)` 按 `votes` 升序均分予实际签署 `ReviewCert` 的复审节点，余数 `case.bond_lemma - reviewers_pool` [含奇数 1 lemma] 永久销毁） |
| `max_fee_lemma` | `Lemma` | 最高直通立案费上限（须 `≥ current_transfer_fee`；按与转账相同规则分流） |
| `content_manifest` | `Vec<ContentBlobRef>` | `0` 项（`challenge_kind ∈ {1, 2}`）、`1` 项 `role = 5 (CHALLENGE_EVIDENCE)`（`challenge_kind ∈ {3, 4}`；压缩 `≤ 64 KiB` / 解压 `1..=262_144 B`），或 **`1..=33` 项 `role = 5`（`challenge_kind == 5`**：与原被拒 `0x01 / 0x03 / 0x20 / 0x22` 交易附件 `1-to-1` 对应，压缩合计 `≤ 96 KiB` / 解压合计 `≤ 384 KiB`，整包稳落 `TxEnvelope ≤ 128 KiB` 内；客户端与 RPC 在投递 `0x64` 同时通过 `0x77 DA_PUSH_SOURCE` 向在线归档与当块 $W$ 见证人直推 `[tx_header, [[0, blob_0], ...]]`，证据缓存与释放生命周期统一遵循 **`SPEC-03 §2.1`**——归档节点核对后单流回 `0x00 \|\| Frame(0x78)` 并在 `Block[filed_block]` 终局后按 `(tx_cid, blob_index)` 逐项永久入 `ArchivableList` [绝不进 `da_confirmed_txs`]；非归档见证人核对通过后仅回单字节 `0x00` 并在在线归档台数 `< 2` 时持续留存直至该 `case_id` 终裁结案供复审者经 `0x72 WANT_SOURCE(tx_cid, blob_index)` 拉取，`≥ 2` 台在线归档时则在 `Block[filed_block]` 终局确认归档落盘后释放，解决 `D06 / N02 / N03`） |

### 1.3 `0x03 PROOF_PATCH`（`0x01 PROOF_SUBMIT` 原地自愈补丁 · `C11` 方案 A 收口）
| 字段 | 类型 | 硬约束 / 校验规则 |
| :--- | :--- | :--- |
| `target_tx_cid` | `Hash32` | 待替换修复的原根 `0x01 PROOF_SUBMIT` 交易 CID（**`C11` 方案 A 边界**：仅支持修补 `0x01 PROOF_SUBMIT`；若前序补丁本身日后再次被撤销，链式二次补丁**始终仍以原根 `root_tx_cid` 为 `target_tx_cid`**；`0x22` 拆题桥接被撤销时直接将路线标 `DEAD`，不走 `PROOF_PATCH`，其已证子目标保留 `PROVED` 并受跨路线纯同比归一化补偿（`100%` 上限）保护！**机器可核对不变量 [H11 / L03]**：导出声明列表逐项与原件全等，仅纯 `: Prop` 证明体允许替换，公开计算体 `def`、实例/白名单属性与 `StubInterfaceProjection` 非证明接口投影均严禁变更，且新证明体经重新审计的传递公理须落于底座白名单内；继承原 `0x01` 模块名与 `0x12/0x13` 名锁，推进活跃版本指针 `0x11[root].active_patch_cid_opt = Some(patch_cid)` 并切换 `effective_deps(root)` 至补丁的 `used_dep_cids_sorted`，解决 `C03`） |
| `foundation` | `String` | 补丁所基于的活跃安全底座版本 |
| `compute_units` | `u16` | `1 ..= params.max_tx_cu` |
| `priority_tip_lemma` | `Lemma` | 每 CU 加急小费 |
| `deps_lock` | `BTreeMap<String, Hash32>` | **`≤ 128` 项、CBOR 编码 `≤ 8 KiB`**（禁止直接或间接引用 `target_tx_cid` 及其受污染下游闭包） |
| `content_manifest` | `Vec<ContentBlobRef>` | 精确 `1` 项：`role = 6 (PATCH_SOURCE)`；压缩 `≤ 64 KiB` / 解压 `1..=262_144 B` |

### 1.4 `0x10 QED_TRANSFER`（直通 `Block` 原生转账）
| 字段 | 类型 | 硬约束 / 校验规则 |
| :--- | :--- | :--- |
| `to_wallet` | `WalletId` | 收款钱包 `32 B` 地址身份哈希（禁止与 `sender` 相同；未花费前不暴露公钥） |
| `amount_lemma` | `Lemma` | 必须 `> 0` |
| `max_fee_lemma` | `Lemma` | 愿意支付的最高转账费上限（须 `≥ current_transfer_fee`；实际按 `current_transfer_fee` 扣费） |
| `memo_opt` | `Option<u64>` | 可选数字路由标签（`None` 编码为 `0xf6` [1 B]，`Some(u64)` 为最短无符号整数 [1..=9 B]；**严禁任意字符串或字节串涂鸦**；供交易所/托管网关单热地址分账防 `0x31` 永久僵尸叶膨胀，仅随已签 `TxHeader` 留档供 RPC/LemmaScan 索引，零状态树写入） |

### 1.4b `0x11 NODE_BOND`（直通 `Block` 一步原子质押入册 / 在岗补仓 · 方案 A2）
> **零 IP 上链 · 零 PoW · 100% 离线可重放入册**：彻底替代旧版 `0x30 NODE_REGISTER`、`32-bit reg_pow` 与旧版 `joined_nodes`。支持两种互斥模式：新节点一次锁定全额可退还底仓 `params.earned_bond_floor_lemma`（主网创世轻起步 **`25 QED`**，未来经 Track 2 LIP 平滑上调至 `50 / 100 QED`，退网 `1 Epoch` 后全额退还 `reward_wallet`）立即满血入册，或在岗节点（如创世冷启动或 LIP 上调底仓后）主动补仓至上限。单笔满载在 `Ed25519` 兼容模式下约 `750 B`、默认 `ML-DSA-44` 模式下约 `6.2 KiB`（均远小于 `16 KiB` `TxHeader` 顶），支付常规通道 B 直通费（计入 `U_tr`），每块新入册硬顶 **`MAX_JOINS_PER_BLOCK = 16`**。

| 字段 | 类型 | 硬约束 / 校验规则 |
| :--- | :--- | :--- |
| `node_id` | `NodeId` | 目标节点 `32 B` 共识身份哈希（`SHA256(CanonicalCBOR(["LMR_NODE_ID_V1", alg_id, pk_bytes]))`） |
| `amount_lemma` | `Lemma` | **入册模式（`register_opt == Some`）**：必须**严格等于** `params.earned_bond_floor_lemma`（主网创世 **`25 QED`**，未来 LIP 可调且硬底线 `≥ 25 QED`；仅 Devnet 覆写底仓为 `0` 时允许 `0`）；<br>**补仓模式（`register_opt == None`）**：须满足 `node_id ∈ 0x01`、`!slashed_phase2`、`amount_lemma ≥ 1` 且 `0x32.get(node_id).unwrap_or(0) + amount_lemma ≤ params.earned_bond_floor_lemma` |
| `max_fee_lemma` | `Lemma` | 最高直通手续费上限（须 `≥ current_transfer_fee`；实际按执行块 `h` 实时 `current_transfer_fee` 扣费） |
| `register_opt` | `Option<NodeRegisterSpec>` | `None` 为补仓；`Some([auth_pubkey: AuthPubKey, seed_pubkey: SeedPubKey, seed_pop_sig: SeedReveal, reward_wallet: WalletId, is_archive: bool, kernel_stack: String (≤ 64 B), supported_foundations_sorted: Vec<String> (1..=4 项升序去重), supported_features_sorted: Vec<u32> (≤ 32 项升序去重), node_sig: AuthSig])`（9 槽，首次入册一次性将 `auth_pubkey` 写入 `0x01` 缓存，后续全链投票仅传 `32 B node_id + AuthSig`；测速为纯本地启动自检！）为首次原子入册：<br>① 校验 `derive_node_id(auth_pubkey) == tx.node_id`、`node_id ∉ 0x01 ∪ 0x02 ∪ 0x03`（含本块更早 `0x11` 入册去重）且 `seed_pubkey` 全花名册唯一（V1 通过 BLS12-381 子群与非无穷远点校验）；<br>② 校验 `node_sig`（`auth_pubkey` 签 `LMR_NODE_REG_V1`，绑定出资人 `hdr.sender`）与 `seed_pop_sig`（`seed_pubkey` 签 `LMR_BLS_POP_V1`，防 rogue-key 攻击）；<br>③ 阶段 3 原子扣款写入 `0x32 || node_id`（`amount > 0` 时）并暂存至 `phase3_joined_nodes`，于阶段 6c 写入 `0x01`（下一块生效，绝不污染本块冻结 `Roster[h-1]`） |

### 1.5 `0x20 GOAL_CREATE`（创建新数学目标）
| 字段 | 类型 | 硬约束 / 校验规则 |
| :--- | :--- | :--- |
| `goal_id` | `String` | `1..=256 B`，全网唯一目标 ID（与所有已存在父/子目标原子查重） |
| `title` | `String` | `1..=512 B`，UTF-8 人类可读标题（仅展示，不进语义匹配） |
| `foundation` | `String` | 题面诞生时的初始锚定底座 |
| `deps_lock` | `BTreeMap<String, Hash32>` | **`≤ 128` 项、CBOR 编码 `≤ 8 KiB`**，锁定题面依赖的上游社区引理 |
| `compute_units` | `u16` | `1..=10`（校验题面合法性 `P : Prop`） |
| `priority_tip_lemma` | `Lemma` | 每 CU 加急小费 |
| `initial_escrow_lemma` | `Lemma` | **单边向上棘轮硬下限 `≥ max(1 QED, 1_000 × u128(ema_base_rate[block_ref]))`**（常态 `1 QED = 1_000_000_000 lemma`） |
| `content_manifest` | `Vec<ContentBlobRef>` | 精确 `1` 项：`role = 2 (GOAL_STATEMENT)`；压缩 `≤ 8 KiB` / 解压 `1..=32_768 B`（核验通过后题面正文直接随 `TxExecutionRecord` 持久化供全网离线重放匹配） |

### 1.6 `0x21 GOAL_SPONSOR`（直通 `Block` 追加赏金）
| 字段 | 类型 | 硬约束 / 校验规则 |
| :--- | :--- | :--- |
| `goal_id` | `String` | 必须指向 `OPEN` 或 `REOPENED` 目标（可追加至任意未闭合且未进入 `PENDING_SUPERSEDE` 的子目标独立池；若希望某子定理无论父题是否已解都永远独立领奖，应以顶层 `GOAL_CREATE` 独立立题） |
| `amount_lemma` | `Lemma` | **单边向上棘轮硬下限 `≥ max(1 QED, 1_000 × u128(S[h-1].0x30.ema_base_rate))`**（常态 `1 QED = 1_000_000_000 lemma`） |
| `max_fee_lemma` | `Lemma` | 最高直通手续费上限（须 `≥ current_transfer_fee`） |

### 1.7 `0x22 GOAL_DECOMPOSE`（多层拆题与桥接分账声明）
| 字段 | 类型 | 硬约束 / 校验规则 |
| :--- | :--- | :--- |
| `parent_goal_id` | `String` | 待拆解的 `OPEN` 或 `REOPENED` 父目标 ID（**硬约束：目标树最大嵌套深度 `MAX_GOAL_DEPTH = 16`**，即 `depth(parent) < 16`，防止无界深链拖垮单块结算，解决 D09） |
| `foundation` | `String` | 须为当前活跃底座且在受治理底座兼容序下 `compatible(foundation, parent_goal.foundation)` |
| `bridge_weight_bps` | `Bps` | 拆题搭桥者自定占比（`0 ..= 10_000`） |
| `subgoals` | `Vec<SubgoalHeadSpec>` | **`2..=32` 项**；每项 `[goal_id: String (1..=256 B), weight_bps: Bps]`；**全网含同批原子唯一**；硬约束每项 `weight_bps ∈ 0..=10_000` 整数且 `bridge_weight_bps + ∑ weight_bps == 10_000` |
| `sincerity_deposit_lemma` | `Lemma` | **必须等于单边向上棘轮值 `max(5 QED, 5_000 × u128(ema_base_rate[block_ref]))`**（常态 `5 QED = 5_000_000_000 lemma`，直接充入父目标 Escrow） |
| `compute_units` | `u16` | `1 ..= params.max_tx_cu`（统一校验全部子题面 `Q_i : Prop` 与柯里化桥接定理 `Q₁ → Q₂ → ... → Qₘ → P`） |
| `priority_tip_lemma` | `Lemma` | 每 CU 加急小费 |
| `deps_lock` | `BTreeMap<String, Hash32>` | **`≤ 128` 项、CBOR 编码 `≤ 8 KiB`** |
| `content_manifest` | `Vec<ContentBlobRef>` | 第 `0` 项为 `role = 3 (DECOMPOSE_BRIDGE)`（压缩 `≤ 64 KiB` / 解压 `1..=262_144 B`），第 `i + 1`（`i = 0..m-1`）项一一对应 `subgoals[i]` 的 `role = 4 (SUBGOAL_STATEMENT)`（单个子题面解压 `1..=32_768 B`，**全部子题面压缩总计 `≤ 32 KiB`、解压总计 `≤ 128 KiB`**，叠加 `≤ 16 KiB` 头后整包最坏 `114,792 B`，稳居 `≤ 128 KiB` 内，解决 `B06 / L02`） |

> **唯一拆题路线键与子目标初态（解决 `C01`）**：`0x22 GOAL_DECOMPOSE` 通过后确定性生成唯一路线键 **`route_id = SHA256(CanonicalCBOR(["LMR_ROUTE_V1", bridge_tx_cid]))`**，建叶 `0x22 || route_id -> [parent_goal_id, bridge_tx_cid, sender, bridge_weight_bps, subgoals, 1 (ACTIVE), null]`（第 7 槽为 `first_ready_block_opt: Option<u64>`）；每个子目标 `subgoals[i]` 同步建叶 `0x21 || subgoals[i].goal_id -> [Some(parent_goal_id), tx.foundation, content_manifest[i + 1].cid, tx.deps_lock, 1 (OPEN), 0, 0, null, null, [], []]`（显式继承本笔 `0x22` 的 `foundation` 与完整 `deps_lock` 副本，`sincerity_deposit_lemma` [常态 `5 QED`] 直接注入父目标 `escrow_lemma`）。若该路线下任意子目标被 `REFUTED (5)`，路线置为 **`4 (REFUTED_SUBGOAL)`** 并清空 `first_ready_block_opt = null`（若该子目标证伪后续被撤销重开且桥接仍健全、其余子目标无 `REFUTED`，路线恢复 `1 (ACTIVE)`）；若 `bridge_tx_cid` 本身被撤销，路线永久置为 **`3 (DEAD)`**。

### 1.8 `0x23 GOAL_COMMIT`（可选反 MEV 优先盲承诺，直通 `Block`）
| 字段 | 类型 | 硬约束 / 校验规则 |
| :--- | :--- | :--- |
| `goal_id` | `String` | 指向任意 `OPEN / REOPENED` 目标 |
| `reopen_epoch` | `u32` | **显式绑定目标当前 `reopen_epoch` 代次**（必须等于收录块执行时该目标的 `reopen_epoch`，彻底杜绝撤销重开后旧承诺跨代重放，解决 B11） |
| `commit_hash` | `Hash32` | `SHA256(CanonicalCBOR(["LMR_GOAL_COMMIT_V1", network, genesis_hash, sender, goal_id, reopen_epoch, source_cid, commit_salt]))`（仅锚定最终闭合文件 `source_cid = SHA256(final.lean)` 原文，**完全独立于前置依赖的 `tx_cid` 与 `block_ref`**，因此深串行多文件大证明可在上传第 1 个前置文件前即于 `t = 0` 精确算死最终承诺哈希！） |
| `window_blocks` | `u64` | **灵活连续上传窗**（取代固定档位枚举）：须满足 **`window_blocks ∈ [params.goal_commit_window_blocks, params.max_commit_window_blocks]`**（主网 V1 为 **`10..=360` 块** = `10 分钟 ~ 6 小时`；硬上限 `360` 块彻底防止巨鲸无限期卡题 DoS！） |
| `max_deposit_lemma` | `Lemma` | **钱包显式授权的最高可退押金上限（滑点保护，须满足 `max_deposit_lemma ≥ required_commit_deposit`；链上阶段 5b 按实算值 `required_commit_deposit` 实扣并锁入 `0x23.deposit_lemma`）**：锚定块前已终局余额 **`prev_escrow = S[h-1].0x21[goal_id].escrow_lemma`**（彻底消灭同块 `1 QED` 赞助卡边界狙击！）与块前棘轮 **`ema = S[h-1].0x30.ema_base_rate`**，令 `min_W = params.goal_commit_window_blocks`、`dW = W - min_W`：<br>① 静态/棘轮底线 `floor_dep = max(params.commit_base_deposit_lemma + dW × params.commit_per_block_deposit_lemma, (10_000 + dW × 400) × u128(ema))`（常态 `10 QED + (W - 10) × 0.4 QED` = `10..=150 QED`）；<br>② **无上限比例曲线 A（`0.05% → 0.40%`）**：`ppm = min(1_000_000, params.commit_base_ppm [500] + dW × params.commit_per_block_ppm [10])`，`escrow_dep = floor(u128(prev_escrow) × u128(ppm) / 1_000_000)`；<br>③ 唯一实扣押金 **`required_commit_deposit(h, G, W) = max(floor_dep, escrow_dep)`**（例：`180,000 QED` 旗舰题 `10m/1h/3h/6h` 依次为 `90 / 180 / 396 / 720 QED`，封死 16 槽廉价卡位；**揭示成功当块立即全额退押**，到期未揭示且目标仍未闭合时 **100% 没收充入目标池**） |
| `max_fee_lemma` | `Lemma` | 最高直通手续费上限（须 `≥ current_transfer_fee`；实际按执行块 `h` 实时 `current_transfer_fee` 扣费） |

> **承诺严格时序公平统一全序、阶段 5b 后置受理（零预演！）与持久化暂缓候选（解决 `B11 / D08 / C09 / C02` 方案 A）**：
> - **唯一严格时序优先键 `cand_key`（同块 `sub_order` 严格对齐阶段执行顺序：阶段 4 直交 → 阶段 5a-2 路线 → 阶段 5b 新增承诺！）**：对同一 `(G, reopen_epoch)` 下的全部候选与未揭示承诺赋予统一 4 元字典序键 **`(candidate_block ASC, sub_order ASC, sub_idx ASC, id_bytes ASC)`**：
>   - 暂缓无承诺直交 `D`（`0x21.deferred_direct_closes_sorted` 条目 `[first_valid_block, exec_idx, tx_cid, goal_match]`）：`(D.first_valid_block, 0, D.exec_idx, D.tx_cid)`；
>   - 就绪自动路线 `R`（`0x22.status == 1 (ACTIVE)` 且 `first_ready_block_opt == Some(rb)`）：`(rb, 1, 0, R.route_id)`（`first_ready_block_opt` 在路线所有子目标首次全部处于 `PROVED` 且未污染/未撤销的块 `h` 持久化写入 `Some(h)`；若后续任一子目标撤销重开或路线退出 `ACTIVE` 则重置为 `null`，日后再次全部 `PROVED` 时写入新高度 `Some(h')`）；
>   - 承诺 `C`（含未揭示与已揭示）：`(C.committed_block, 2, C.block_ledger_index, C.commit_tx_cid)`（享有闭区间 `[committed_block + 1, committed_block + window_blocks]` 等待权，每钱包单目标限 1 笔在途 `0x23` 承诺、单目标总活跃承诺上限 `16` 笔）。
> - **唯一阻断谓词与反迟到抄袭铁律（跨块承诺绝对优先、同块先到直交防反超）**：候选 `X` 被阻断**当且仅当**存在尚未揭示的活跃承诺 `U`（`revealed_by_opt == None` 且尚未过期没收）满足 **`cand_key(U) < cand_key(X)`**。由此：
>   - **跨块优先**：更早块 `h1 < h2` 的承诺 `(h1, 2, ...)` 依然严格优先于后块 `h2` 的直交 `(h2, 0, ...)` 和路线 `(h2, 1, ...)`；第 2 块的暂缓直交 `D (2, 0, ...)` 仅被第 1 块承诺 `A (1, 2, ...)` 阻断，第 3 块晚到的新承诺 `B (3, 2, ...)` 既**不能阻断 `D`**、也**不能抢先于 `D` 获胜**；
>   - **同块零反超**：由于本块新增 `0x23 GOAL_COMMIT` 延后至阶段 5b 受理，同块阶段 4 刚入队的暂缓直交 `(h, 0, ...)` 与就绪路线 `(h, 1, ...)` 天然排在同块阶段 5b 新承诺 `(h, 2, ...)` 之前，彻底杜绝同块后发承诺反向插队！
>   - **首次揭示幂等与跨期保留**：当 `0x01` 匹配活跃承诺 `C` 时，必须检查 `C.revealed_by_opt == None`（禁止对已揭示承诺二次覆写或二次退押，重复匹配提交须由提议人构块剔除）；首次合法揭示时，阶段 4 **立即原路退还 `C.deposit_lemma`（置 `deposit_lemma = 0`）并持久化写入 `C.revealed_by_opt = Some([h, exec_idx, tx_cid, goal_match])`**。已揭示待决的 `C` **即使跨过自身 `expires_block` 也绝不没收或删除**（持续占该钱包单目标 1 槽与总 16 槽直至获胜或目标闭合/冻结清理）；
>   - **暂缓直交队列 `16` 条硬顶**：当目标存在更早未揭示承诺而新无承诺直交拟写入 `0x21.deferred_direct_closes_sorted` 且该队列已满 **`16`** 条时，提议人**必须将该第 17 条直交从 `executed_tx_refs` 剔除（0 扣费、0 序号消费，硬塞入块整块非法）**；
>   - **等待期候选失效处理（含间接污染恢复与 `TAINTED` 桥）**：若待决已揭示承诺或暂缓直交所绑定的 `tx_cid` 在等待期内变为 `REVOKED_UNSOUND` 或 `TAINTED`（`taint_reasons_sorted != []`），重检时跳过该无效候选（若同一 `reopen_epoch` 内闭合前通过 `0x03` 恢复为 `HEALED` **或因上游修复回到 `CONFIRMED`**，则恢复按原 `cand_key` 参选；一旦目标闭合、进入 `PENDING_SUPERSEDE` 或 `reopen_epoch` 递增，则彻底清空旧代全部 `0x23` 与 `deferred_direct_closes_sorted`）；同理，若 `ACTIVE` 路线的 `0x22` 桥接本身处于 `TAINTED`（上游污染但未自身撤销），重检时暂缓该路线并清空 `first_ready_block_opt = null`，待桥接恢复 `CONFIRMED`（`taint_reasons_sorted == []`）且全部子目标仍为健全 `PROVED` 时重新写入新高度 `Some(h')`。
> - **零预演单遍后置受理（`BlockBody.ledger_txs` 分区有序 · 彻底删除阶段 3 干跑预演！）**：`BlockBody.ledger_txs` 强制分区为前段常规直通（`0x10 / 0x11 / 0x21 / 0xF0`，于阶段 3 执行）与后段新增 `0x23 GOAL_COMMIT`（于阶段 5b、即阶段 4 即时闭合与阶段 5a 过期清算/重检/放款全部完成后顺序执行；若 `ledger_txs` 中在任一 `0x23` 之后出现非 `0x23` 交易则整块非法！）。阶段 5b 直接校验实时目标状态 `status ∈ {OPEN, REOPENED} && reopen_epoch == tx.reopen_epoch` 即可决定受理与否，**彻底消灭向后预演复杂度**（提议人构块时剔除不合格 `0x23`，未收录者 0 扣费、0 序号消费；阶段 3 转账到账或阶段 4 揭示退押所得余额均可确定性用于本块阶段 5b 的新承诺）。
> - **阶段 4 直交优先于阶段 5a 末块没收（统一路线闭合至阶段 5a-2，解决 `D08 / C02 / M02 / J3`）**：在块 `h` 阶段 4 中，每笔合法揭示或直交一旦满足**不存在更早未揭示承诺且自身为当前最小 `cand_key` 有效候选**，**当场在阶段 4 立即原子闭合 `G` 并原路退还该目标下全部其余 `0x23` 承诺押金（含恰于 `expires_block == h` 到期者！）**——**全部父目标自动路线闭合统一留待阶段 5a-2 按 `(goal_depth DESC, goal_id_utf8 ASC)` 自底向上循环执行（严禁在阶段 4 闭合子题时递归抢关父题！）**；进入阶段 5a 后，仅对仍未闭合的目标先整批没收 `expires_block == h && revealed_by_opt == None` 的过期承诺押金进池并删叶，再按 `(depth DESC, goal_id ASC)` + `cand_key` 严格升序选取首个未受阻有效候选闭合 `G` 并退还其余未决承诺押金；全部结题与放款完毕后进入阶段 5b 顺序受理本块新增 `0x23 GOAL_COMMIT`。CLI 提交前须先确认前置承诺已入块终局，再签发锚定最新块的 `PROOF_SUBMIT`。

### 1.9 `0xF0 DEVNET_AIRDROP`（仅 `DEVNET` 有效）
| 字段 | 类型 | 硬约束 / 校验规则 |
| :--- | :--- | :--- |
| `recipient` | `WalletId` | 领取 `1 tQED` 的测试钱包 `32 B` 地址（**拆分为条件建叶 + 无条件入账，解决 `B07`**：① 若 `0x31 \|\| recipient` 尚不存在，则创建空叶 `[0, 0, 0, null]`；② **无论该叶是否已存在**，均无条件向 `0x31 \|\| recipient` 记账 `+1 tQED` 并计入 `minted[h]`；③ 统一按阶段 3 模板消费 `header.sender` 的单一全账户 `u64` 位图并推进连续 `base_seq` [完整覆盖既有钱包、自领首笔 `seq_num = 2` 保留第 1 位缺口、代领他人及跨块复领，绝不重置既有位图，解决 `C02 / C18 / B07`]；按 `(recipient, block_height)` 每块限 1 次；**`MAINNET` 与 `TESTNET` 所有解码/转发/出块/历史同步入口见 `0xF0` 均直接报 `FORBIDDEN_ON_PRODUCTION_NETWORK`**） |

---

## 2. 通道二：节点生命周期控制消息（`NodeControlEnvelope` · Tag `0x31..0x32`，`MAX_FRAME_BYTES = 16 KiB`）

> **设计原则与同高冲突优先级（解决 `P0-09 / H01 / C07` 方案 A · 方案 A2 精简）**：严格由节点自身 `node_id` 私钥签名、**0 Gas 费、绝不碰冷钱包私钥**；`reward_wallet` 严格仅为收款公钥，**绝不使冷钱包或同钱包其他节点承担连带罚没责任**。节点入册已升级为通道一 `0x11 NODE_BOND`（零 `0x30` 独立帧、零 IP 上链），家宽/服务器切换公网 IPv4/IPv6 或跨机房迁移只需携带同一 `node_id` 密钥直连 `iroh`，**零链上操作**！同节点同高度控制优先级为 **`NODE_LEAVE > NODE_HEARTBEAT`**（已受理 `NODE_LEAVE` 则忽略同块心跳；已入册 `0x01`、处于退网锁仓期 `0x02` 未清零、或已永久吊销 `0x03` 的 `node_id` 均禁止再次 `0x11` 入册）。**`LEASE_EXPIRED` 与 `GRACEFUL_LEAVE` 一致**：节点因租约过期被移出时**绝不视作罚没**，其 `0x32` 底仓原子移入 `0x02` 退网锁仓表并于 `unlock_block = h + params.blocks_per_epoch`（无未决争议时）退还 `reward_wallet`，而既有的 `0x33` 未成熟收益留在原叶按原 `mature_block` 到期自动兑付（绝不合并重算，若在锁期内被实锤罚没则阶段 2 一并扫清 `0x02`、`0x32` 与全部剩余 `0x33`！）。

### 2.0 外层信封 `NodeControlEnvelope`
| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `version` | `u8` | 固定 `1` |
| `node_id` | `NodeId` | 节点 `32 B` 共识身份哈希（从 `0x01` 读取其缓存的 `auth_pubkey` 验签） |
| `block_ref` | `u64` | 锚定最新已终局块高度 `H`（`NODE_LEAVE / NODE_HEARTBEAT` 须满足 `h ∈ [H+1, H+2]`） |
| `control` | `(u8, NodeControl)` | `[tag, tuple]`（`0x31 / 0x32`；帧头 `msg_tag` 须与内层 `tag` 一致；`0x30` 已退役留空） |
| `sig` | `AuthSig` | `node_id` 对 `LMR_NODE_CTRL_V1` 的带算法标签签名（`ML-DSA-44` 默认 / `Ed25519` 兼容） |

### 2.1 `0x31 NODE_LEAVE`（优雅退网 · 空载荷 `[]`）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| *(空元组 `[]`)* | `()` | 退网原因（正常离开 / 维护 / 迁移）留在客户端本地日志，不进共识载荷；**收录于块 `h` 的阶段 6 统一映射为块层 `1 = GRACEFUL_LEAVE` 拟退册请求：当满足 4 席守卫实际离册时移出 `Roster[h]`（自 `Block #(h+1)` 起不再承担见证/验题职责），并将 `0x32` 底仓移入 `0x02` 于 `unlock_block = h + params.blocks_per_epoch` 且无待决案件时于阶段 5 退还，既有 `0x33` 未成熟收益留在原叶按原 `mature_block` 到期兑付；若触发 4 席守卫则暂留 `Roster[h]` 并置 `leave_deferred = true` 停发后续活跃奖励（解决 `C07 / B01`）** |

### 2.2 `0x32 NODE_HEARTBEAT`（30 分钟签名保活 + 属性、Feature 信号与归档封存承诺 · 4 槽）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `is_archive` | `bool` | 当前归档模式开关（收录块 `h` 阶段 6 即更新 `0x01.is_archive`，阶段 7 同步生效——关闭当块即退出归档分奖池并删除 `0x07` 封存承诺；**新开启归档须先完成历史封存并经一轮定时抽检方进入 `final_active_archives`**，创世归档直接入集，解决 `C12 / A2`） |
| `supported_foundations` | `Vec<String>` | 本地已校验底座列表（`1..=4` 项，按 UTF-8 原始字节严格升序去重） |
| `supported_features` | `Vec<u32>` | 严格升序去重待激活 LIP 编号列表（每项 `lip_id ≥ 1`、`len ≤ 32`；有实际产出的节点已在阶段 6b 自动续租，`NODE_HEARTBEAT` 用于低负载空闲保活、能力更新、解除 `leave_deferred` 以及**本地目标 `supported_features` 与已终局 `0x01` 不一致时（进入投票窗、窗口到期撤回或提案已锁存清理）主动上报刷新 `0x01`**——客户端必须跟踪终局确认状态，若 2 块后仍未落链则退避错峰重锚重发（优先续租与撤回）；同一 `(node_id, block_ref)` 多份不同心跳按 `NODE_LEAVE >` 规范 CBOR 字节序最大者唯一确定，彻底消除“僵尸 LIP”与平局分歧！） |
| `seal_commitment_opt` | `Option<[u64, Hash32]>` | **`rc17` 归档专属封存总根承诺 `[sealed_sectors, replica_super_root]`**：仅当 `is_archive == true` 且本地已完成至少 `1` 个 `32 MiB` Sector 封存时允许非空（`sealed_sectors ≥ 1`；`is_archive == false` 时必须为 `null`）。阶段 6b 写入 `Roster` 树 `0x07 \|\| node_id -> [sealed_sectors, replica_super_root]`（归档关闭、退网或被罚没时必删 `0x07`）。`replica_super_root` 为归档节点已封存全部 Sector `0 .. sealed_sectors - 1` 的扁平二叉树根（叶子哈希 `SHA256(0x00 \|\| u64_be(s) \|\| sector_root_s)`，奇数叶原样上提） |

> **确定性零分叉续租规则（彻底解决 B01 & P1-22 & B03）**：**严禁任何状态更新读取 `FinalityCert` 签名子集**（避免同一块存在不同合法 `Q(W)` 证书导致状态根分叉）。每个已终局块 `h` 仅凭不可变 `(BlockHeader[h], BlockBody[h])` 中的确定性记录将相关节点租约统一顺延至 `h + params.lease_expiry_blocks`（主网 V1 默认 `h + 30`）：
> 1. 本块 `orig_proposer_id`；
> 2. 本块 `executed_tx_refs` 所指 `OutcomeCert.attestations` 的全体签票 Checker；
> 3. 本块 `passed_archive_nodes` 的全部归档节点（每 5 块审计块）；
> 4. 本块 `node_updates` 中提交合法 `NODE_HEARTBEAT` 的节点。
> 阶段 6 严格**先应用本块全部续租，再剔除 `lease_until_block < h` 的过期节点**（每次有效事件仅于当块单次刷新为 `h + params.lease_expiry_blocks` [主网 V1 默认 `h + 30`]，绝不重复顺延旧事件）。

---

## 3. 通道三：单一业务 ALPN `/lemmarium/wire/1` 通信包（Tag `0x40..0x7A`）

### 3.1 连接准入握手（Stream 0 必经，Tag `0x40`，`MAX_FRAME_BYTES = 8 KiB`）

#### `0x40 PEER_HELLO`（双向对称互发，将 `iroh` QUIC 传输层 `EndpointId` 绑定至可插拔后量子共识 `NodeId`）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `protocol_version` | `u16` | 固定 `1`；不匹配立即断连 |
| `network` | `Network` | `1 = MAINNET`, `2 = TESTNET`, `3 = DEVNET`；不匹配立即断连 |
| `genesis_hash` | `Hash32` | 创世哈希；不匹配报 `GENESIS_HASH_MISMATCH` 立即断连 |
| `latest_block` | `u64` | 本地最新已终局 `Block` 高度（提示字段，**落后绝不断连**，触发追块同步，解决 H07 & H13） |
| `latest_block_hash` | `Hash32` | 本地最新已终局 `Block` `header_hash`（高度 `0` 时为 `genesis_state_hash`，提示字段） |
| `is_archive` | `bool` | 本地是否开启归档（仅作路由提示，不决定链上补贴） |
| `observed_peer_addr` | `Option<String>` | `≤ 64 B`，回报观测到的对端直连地址（仅作 NAT 诊断提示） |
| `node_id` | `NodeId` | 对端 `32 B` 共识节点身份哈希（与传输层 `iroh` 密钥彻底解耦） |
| `iroh_endpoint_id` | `Hash32` | 对端当前 QUIC TLS 认证的 `32 B` `iroh::EndpointId`（接收端强制校验等于底层 TLS 连接对端 `EndpointId`） |
| `auth_pubkey_opt` | `Option<AuthPubKey>` | 若 `node_id` 尚不在本机 `0x01`（如新入网或纯同步节点）则填 `Some(pk)` 且验 `derive_node_id(pk) == node_id`；已在册节点可填 `null` 省 `1,317 B` |
| `handshake_nonce` | `Hash32` | `32 B` 随机防重放盐（建议每连接刷新） |
| `handshake_sig` | `AuthSig` | 共识私钥对 `LMR_PEER_HELLO_V1([node_id, iroh_endpoint_id, handshake_nonce])` 的 `ML-DSA-44 / Ed25519` 签名 |

### 3.2 快路径委员会与争议复审微通道（Tag `0x50, 0x51, 0x53, 0x55, 0x56`；`0x52` 与 `0x54` 已退役留空）

#### `0x50 COMMITTEE_PROPOSE`（RPC → 中签委员会 `[C0..C_{m-1}]`，`MAX_FRAME_BYTES = 256 KiB`）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `tx_envelope` | `TxEnvelope` | `[TxHeader, blobs]`（总计 **`≤ 128 KiB`**；Checker 校验钱包签名、头 `≤ 16 KiB`、余额与 64 槽滑窗、所有 `blobs` 哈希与 `chunk_root`；建议 Checker 本地首接 `0x50` 时执行非共识新鲜度护栏 `local_head - block_ref ≤ 2` 防囤旧低价票套利） |
| `attempt` | `u8` | 派单轮次（初始 `0`；仅当因节点掉线或孤立慢机导致池内任何结论均未达 `k` 票时递增为 `1`、`2`，上限 `2`。**确定性扩池 `3 → 5 → 7`（未来 LIP 升至 `m = 5` 时自动为 `5 → 7 → 9`）且单张证书严禁跨 `attempt` 混票 [解决 B04 & D02]**：委员会按 §6.3 确定性排序出至多 `params.committee_size_m + 4` [V1 为 `7`] 席固定候选池 `ranked` [不含 `attempt` 进哈希]，`attempt = 0 / 1 / 2` 合法签名池依次为前 `min(ranked.len(), m_base + 2 × attempt)` 席 [V1 稳态 `3 / 5 / 7`]；进入 `attempt + 1` 后，原快机 100% 留队直接复用本地计算结果，新旧活跃成员在同一 `attempt + 1` 下重新提交 `COMMIT/REVEAL` 并密封！） |

#### `0x51 COMMITTEE_COMMIT`（中签 Checker ↔ 全部同池 Checker，`MAX_FRAME_BYTES = 8 KiB` · 两步去中心化直连）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `tx_cid` | `Hash32` | 目标交易 ID |
| `attempt` | `u8` | 对应派单轮次 |
| `checker_node_id` | `NodeId` | 本名中签 Checker `32 B` 节点共识身份 |
| `commit_hash` | `Hash32` | `SHA256(CanonicalCBOR(["LMR_COMMITTEE_COMMIT_V1", outcome_hash, nonce, checker_node_id]))`（直接承诺完整可重建的 `outcome_hash`，含目标匹配与 `stub_cid`！） |
| `sig` | `AuthSig` | `checker_node_id` 对 `LMR_COMMIT_V1` 的带算法标签签名 |

> **两步去中心化 Commit → Reveal + 防蹭签白嫖双护栏（已移除 `0x52` 与 `C_min` 单点聚合人）**：每个 Checker 算完后向同委员会其余成员直发 `0x51 COMMITTEE_COMMIT`；一旦本机收齐（含自身）**`≥ k` 份有效 `0x51`**（若尚未凑齐全部 `m` 份，可在本地软等 `2~3 s` 给略慢的诚实机一同入围分账），即可发出 **`0x53 COMMITTEE_REVEAL`**：
> 1. **仅向已承诺成员单播 `0x53`**：诚实节点**严格只向本机已收到有效 `0x51 COMMIT` 的同组 Checker 与入口 RPC 发送 `0x53`**（绝不向尚未提交承诺的委员会成员泄露 `outcome` 与签名）；
> 2. **打包人“先到先收不可替换”防蹭签铁律**：任意成员或入口 RPC 率先凑齐 `≥ k` 份匹配 `0x53` 即可组装并经 `iroh-gossip` 广播 `0x80 / 0x81`；见证人/打包人一旦缓存了某 `tx_cid` 的首张合法 `0x80 / 0x81`，**严禁被后到的同结论证书替换（哪怕后到版本签名数更多！）**，彻底阻断懒节点在 Gossip 看到 `0x80` 后抄录拼接自身签名蹭分手续费！

#### `0x53 COMMITTEE_REVEAL`（Checker ↔ 委员会 & RPC，**`MAX_FRAME_BYTES = 64 KiB`**，解决 B06）
> **零歧义可独立验签（解决 P0-03 & B04）**：每位 Checker 仅对唯一确定的 **`outcome_hash = SHA256(CanonicalCBOR(outcome))`** 连同自身 `(checker_node_id, nonce, heartbeats_raw)` 在同一 `attempt` 下签发 `LMR_REVEAL_V1`！聚合回执只需保存一份公共 `outcome` + 每位成员的 `[checker_node_id, nonce, heartbeats_raw, sig]`，任何第三方无需本地缓存即可 100% 逐字节重建并验签！
> - **失败/缺省不变量与违规公理硬顶（解决 `B04 / H04 / N05 / A4`）**：`verdict_kind == 2 (REJECT_DETERMINISTIC)` 时，必须满足 `stub_cid == null`、`goal_match == 0`、`matched_decl == null`、`used_dep_cids == []`、`exported_decls == []`；**全协议硬顶 `transitive_axioms.len() ≤ 16` 且每项 `≤ 128 B`（CBOR 数组编码 `≤ 2,081 B`）**——仅当 `reject_kind == 3 (AXIOM_VIOLATION)` 时填入按 UTF-8 升序的前至多 `16` 个违规公理名，其余拒因均为 `[]`。由此在最坏 100% `ML-DSA-44` 嵌套结构（`16,384 B` 顶格头 + `2,081 B` 16 条违规公理 + **`9` 份顶格独立签名**）下，`0x81 COMMITTEE_REJECT` 含标签总长实测为 **`41,084 B ≤ 64 KiB`**（数学保证 3/5/7/9 签均永不超帧！）。按同一 `(verdict_kind, reject_kind, outcome_hash)` 分别计唯一合格签名，未达 `required_votes` 严禁合并成收费驳回（解决 M04）。
> - **在线 Commit-Reveal、动态扩池时钟与首轮盖棺定论规则（解决 `H03 / H08 / N04 / N06 / C02 / J1`）**：`0x51` 为防抄作业在线传输约束（不永久入链）。单轮补派超时按连续单调公式 **`window_sec = params.tx_inclusion_window_blocks × params.block_duration_sec`**，**`attempt_timeout_sec = max(3, min(floor(window_sec / 3), max(min(15, floor(window_sec / 3)), floor(params.block_duration_sec × 3 / 4), ceil(cu_declared × 1.5))))`**（主网 V1 `window_sec = 900s`：`1..30 CU → 45s`、`60 CU → 90s`、`200..300 CU → 300s`；极短块 Devnet 自动缩至 `≤ floor(window_sec / 3)`；注：300 CU 单机墙钟硬杀 `735s` 为总耗时兜底，不得按 3× 简单叠加）。池内**任何结论率先凑齐 `≥ k` 票即当场密封**（若首轮 `attempt = 0` 即有 `≥ k` 名独立 Checker 命中 `reject_kind = 6 (RESOURCE_LIMIT_EXCEEDED)` [墙钟/OOM 强杀来不及读取计量值时 `heartbeats_raw` 填 `0`]，直接盖棺定论签发 `0x81` 吃掉全额 CU，绝不浪费替补触发扩池！若某孤立恶节点乱报错误 `REVEAL`，因无法凑齐 `k = 2` 且自动扩池 `3 → 5 → 7` 绕过它，该节点拿不到 1 分钱；若 `≥ k` 台串谋将假 `0x80` 或 **`reject_kind ∈ {1..5}` 假 `0x81`** 塞入区块，则统一由 `0x02 PROOF_CHALLENGE` 罚没；`reject_kind = 6` 与 `PASS` 的分歧本身不触发挑战！）。若同一 `tx_cid` 出现多张合法 `≥ k` 同结论证书，提议人**先到先收唯一 1 份 `cert_hash` 写入 `executed_tx_refs`**（异结论亦以最先入块选定的合法 `cert_hash` 为准）。签发 `PASS` 的 Checker 以有界 LRU 缓存（推荐 `min(512 MiB, 30% × 热缓存上限)`，尽力保留近 10 块）响应 Archive 的 `0x72 WANT_SOURCE` 兜底补拉。

| 结构 | 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- | :--- |
| **`CommitteeOutcome`**<br>*(公共确定结论，`outcome_hash = SHA256(CanonicalCBOR(outcome))`、`≤ 32 KiB`)* | `tx_cid` | `Hash32` | 对应 `TxHeader` 交易 ID |
| | `block_ref` | `u64` | 锚定快照高度（锁定 `Roster[block_ref]` 与 `base_rate[block_ref]`） |
| | `verdict_kind` | `u8` | `1 = PASS`, `2 = REJECT_DETERMINISTIC`（**Priority 0 无结果释放预占仅限三类非提交者侧故障**：上游 `deps_lock` 不可达、本地沙盒启动异常，或 **`SPEC-02 §3.2/§5.1` 极窄非超时/非 OOM 导出器内部缺陷** [M0 已废除独立 15 s 免费自编回验超时]；原件与自编回验共享的 `6 GiB` OOM 与动态墙钟硬杀一律归入收费 `reject_kind = 6` 吃掉提交者全额 CU！） |
| | `reject_kind` | `u8` | `verdict_kind == 1` 时恒为 `0`；`verdict_kind == 2` 时取：`1 = HEARTBEAT_EXCEEDED`, `2 = TYPE_ERROR`, `3 = AXIOM_VIOLATION`, `4 = SYNTAX_OR_CANONICAL_ERROR`（含导出 `CommitteeOutcome` CBOR `> 32 KiB` [`32,768 B`] 或解压规范 `Stub.lean > 65,536 B` [按解压原文判定消除压缩级别分歧，解决 `L02`]）, `5 = INVALID_GOAL_OR_BRIDGE`, **`6 = RESOURCE_LIMIT_EXCEEDED`**（命中 `6 GiB` cgroup OOM 或动态墙钟硬杀 `> max(wall_clock_min_sec, ceil(cu_declared × wall_clock_base_ms_per_cu × (10_000 + wall_clock_slack_bps) / 10_000_000))`（V1 `120s / 2_041 ms/CU / +20%`，`300 CU → 735s`）；结论负载全清零，计费 95% 销毁 + 5% 打包人 + **0% Checker** 防刷费） |
| | `verdict_hash` | `Hash32` | `SHA256(CanonicalCBOR(["LMR_VERDICT_V1", network, genesis_hash, foundation, tx_cid, used_dep_cids, exported_decls, transitive_axioms, stub_cid_opt, goal_match, matched_decl_opt, verdict_kind, reject_kind]))` |
| | `stub_cid` | `Option<Hash32>` | `PROOF_SUBMIT / PROOF_PATCH` 通过时为 `SHA256(stub_lean_raw_bytes)`（**直接将 Stub 原文纳入签名承诺，解决 P0-03**）；其余或驳回为 `null` |
| | `goal_match` | `u8` | `0 = NONE`, `1 = PROVED`, `2 = REFUTED` |
| | `matched_decl` | `Option<String>` | 当 `goal_match != 0` 时为实际闭合的公开声明全名 |
| | `used_dep_cids` | `Vec<Hash32>` | 经 Lean `usedConstants` 审计得到的真实使用上游 CID 升序去重列表（支撑跨路线精确补偿与最小失效闭包；按整交易粒度归因，解决 B11） |
| | `transitive_axioms` | `Vec<String>` | **`≤ 16` 项、每项 `≤ 128 B`**，完整展开上游 Stub 后的传递公理升序去重列表（通过时均须在底座白名单内；仅 `reject_kind == 3` 填入升序前至多 16 项违规公理，确保 `0x81 ≤ 64 KiB` [`65,536 B`]，解决 H04/A-2） |
| | `exported_decls` | `Vec<ExportedDecl>` | **`≤ 128` 项**，每项 `[name: String (≤ 128 B), kind: u8, type_hash: Hash32]`，按 `name` 升序去重（`kind: 1=theorem, 2=def, 3=structure, 4=inductive, 5=instance`；`REJECT` 时为 `[]`；最坏 128 顶格声明 + 128 依赖 + 16 公理 = `27,930 B ≤ 32 KiB`） |
| **`CommitteeReveal`** | `tx_cid` | `Hash32` | 目标交易 ID |
| | `attempt` | `u8` | 对应派单轮次 |
| | `outcome` | `CommitteeOutcome` | 公共确定性结论 |
| | `checker_node_id` | `NodeId` | 本名入围 Checker `32 B` 节点共识身份 |
| | `nonce` | `Hash32` | `COMMIT` 阶段使用的 32 B 随机盐 |
| | `heartbeats_raw` | `u64` | `-j 1 -DElab.async=false` 原始总心跳计数（含原件 Elaboration + 导出 + Stub 自编回验共享预算，`1 CU = 20_000_000` 原始心跳，消除 `/ 1000` 舍入歧义与 15 s 免费自编回验 DoS；不进入 `CommitteeOutcome` 共识哈希，仅在各票 `0x53` 按 `≤ budget_raw` 谓词核验） |
| | `sig` | `AuthSig` | `checker_node_id` 对 `LMR_REVEAL_V1` 的带算法标签签名 |

#### `0x55 REVIEW_VOTE` & `0x56 REVIEW_CERT`（独立复审庭闭环裁决：V1 `5` 人 `≥ 4/5`，未来 LIP 可升 `7` 人 `≥ 5/7`，`0x55 ≤ 8 KiB` / `0x56 ≤ 32 KiB`）
> **极简单一路径立案、延迟组庭与 `panel_epoch` 重抽生命周期（已彻底移除 `0x54` 未入块案卷旁路）**：
> - **同目标同时限 1 未决案 + 唯一 `case_id`**：全网所有证明与恶意拒单争议统一经链上 **`0x02 PROOF_CHALLENGE`** 触发；同一 `target_tx_cid` 在任意时刻至多允许 **1 笔活跃未决案件**，按 `target_tx_cid` 维度维护从 `0` 起步的连续递增序列 `case_nonce: u32`，生成唯一 **`case_id = SHA256(CanonicalCBOR(["LMR_CASE_V1", target_tx_cid, case_nonce]))`**。若旧案被 `DISMISSED`（没收旧挑战者押金），后续真白帽仍可抵押新押金以 `case_nonce + 1` 提交新证据立案！
> - **先终局立案再组庭拉卷（V1 `review_panel_size = 5, review_quorum = 4` · `panel_height` 参数冻结）**：`Block[filed_block]` 构块阶段 6.5 计算并写入 `panel_height / panel_epoch`，**待 `Block[filed_block]` 终局后复审者方才开始外部拉卷**：仅当 `filed_block` 当块合格可用复审节点数 `M_rev ≥ params.review_panel_size`（V1 `≥ 5`）时置 `panel_height = filed_block, panel_epoch = 0, status = 2 (IN_REVIEW)`；若不足则保持 `status = 1 (PENDING_PANEL), panel_height = 0, panel_epoch = 0` 等待首次满足席位的块 `h*`。**进入 `IN_REVIEW` 当刻即冻结该届复审参数 `(review_panel_size, review_quorum, panel_timeout_blocks)` 至 `panel_height` 对应 `ProtocolParams::for_block(panel_height)`**（期间即使 LIP 升档至 `(7, 5)`，已组庭的旧 5 人庭仍按原 `(5, 4)` 裁决直至超时重抽！）。中签复审者按 §6.3 确定性抽取（软优先满 24h 预热节点，不足自然补齐，排除原认证签者、挑战者及同钱包与 `leave_deferred` 节点），通过 `0x72 WANT_SOURCE(tx_cid, blob_index)` 按 **`blob_index = 0..manifest.len()-1`**（类型 5 覆盖至多 33 项）拉取目标源码与挑战证据重放；**历史缺件先标材料未齐等待补件，绝不直接裁为 `DISMISSED`**。
> - **缺员挂起与严格单调 `panel_epoch` 重抽（解决 `D06 / C08`）**：若 `IN_REVIEW` 满冻结的 `panel_timeout_blocks`（V1 `30` 块）未出 `≥ review_quorum` `ReviewCert`，在仍满当前 `params(h).review_panel_size` 席时递增 `panel_epoch += 1, panel_height = h` 按新参数重抽；若已缺员则退回 `PENDING_PANEL` 且保留当前 `panel_height (> 0)` 与 `panel_epoch` 绝不归零，待后续再次凑足席位时强制递增 `panel_epoch += 1` 并更新 `panel_height = h`！`0x55` 去重键为 `(case_id, panel_height, panel_epoch, reviewer_node_id)`。

| 结构 | 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- | :--- |
| **`ReviewRuling`**<br>*(公共裁决，`ruling_hash = SHA256(CanonicalCBOR(ruling))`)* | `case_id` | `Hash32` | 唯一案件 ID |
| | `panel_height` | `u64` | 必须严格等于链上该案当前活跃 `panel_height`（双保险防跨届投票重放，解决 `C08`） |
| | `panel_epoch` | `u32` | 必须严格等于链上该案当前活跃单调递增 `panel_epoch`（绝不重置回 `0`，解决 `D06 / C08`） |
| | `target_tx_cid` | `Hash32` | 被复审交易 CID |
| | `verdict` | `u8` | `1 = UPHELD_COMMITTEE_LIE`（罚没 `offending_nodes` 各自当前尚存底仓+未成熟收益 [`floor(slashed / 2)` 归挑战发起方 `case.payout_wallet`，余数含奇数 1 lemma 销毁] 并永久吊销；全额退还 `case.bond_lemma` 押金；若目标为 `0x11` 则撤销并走反向闭包，若目标为 `0x15` 恶意拒单则将 `0x15.reject_kind` 永久置 `0 (REVOKED_FALSE_REJECT)` 标记平反防二次挑战，受害者以新 `seq_num` 重提；注：**赏金归挑战发起方 `case.payout_wallet`**，第三方代诉与原作者不同，协议不另增发补偿！）, `2 = UPHELD_KERNEL_OR_EXPORT_BUG`（不罚没诚实节点；同样全额退还 `case.bond_lemma` 押金并撤销 `0x11` 目标允许 `0x03 PROOF_PATCH`，或将 `0x15.reject_kind` 置 `0` 标记平反）, `3 = DISMISSED`（维持原判并从受波及目标移出本 `case_id`；没收全部 `case.bond_lemma`：`reviewers_pool = floor(case.bond_lemma / 2)` 按 `votes` 升序商余均分予实际签票复审者，余数 `case.bond_lemma - reviewers_pool` [含奇数 1 lemma] 永久销毁） |
| | `offending_nodes` | `Vec<NodeId>` | 仅 `verdict == 1` 时按原始字节严格升序去重填入签署错误结果的作恶 `node_id` 列表（须非空且 100% 属于 `case.at_risk_nodes_sorted`，否则整张 `ReviewCert` 非法拒收，解决 `C06`） |
| **`0x55 REVIEW_VOTE`** | `ruling` | `ReviewRuling` | 复审结论 |
| | `reviewer_node_id` | `NodeId` | 中签复审节点 `32 B` 共识身份 |
| | `sig` | `AuthSig` | `reviewer_node_id` 对 `LMR_REVIEW_VOTE_V1` 的带算法标签签名 |
| **`0x56 REVIEW_CERT`** | `ruling` | `ReviewRuling` | 公共复审结论 |
| | `votes` | `Vec<[NodeId, AuthSig]>` | 按 `reviewer_node_id` 原始字节严格升序去重的 **`≥ params.review_quorum`**（V1 `≥ 4/5`，未来 LIP 可升 `≥ 5/7`）份合法复审签名（直接写入 `BlockBody.resolved_disputes` 链上执行并永久可重放） |

### 3.3 慢路径真 BFT 共识、纯拉取提案同步、双签举报与纯账本转发（Tag `0x60..0x66`；`0x61` 点对点 `MAX_FRAME_BYTES = 8 MiB`，`0x64 ≤ 16,400 B`，`0x66 ≤ 16 KiB`，`0x65 ≤ 1 KiB`，`0x60 / 0x62 / 0x63 ≤ 8 KiB`）

> **真 BFT 跨轮锁定、超时不改签、证据恢复与三层不锁链规范（彻底解决 P0-01 / P0-02 / B02 / D01 / D03 / D04 / A06 / A07）**：
> - **生产网（`MAINNET` / `TESTNET`）真 BFT 底线与三层不锁链保护（解决 D01）**：
>   1. **真 BFT 门槛**：创世 `MIN_GENESIS_NODES = 4`（`W = 4, Q = 3`，交集 `2 > 1`）→ 稳态 `W = 5, Q = 4`（交集 `3 > 1`）。每高度 `W` 仅由 `Roster[h - 1]` 经 §6.3 确定性 VRF 抽签唯一导出（`W = min(5, Roster[h - 1].len())`），严禁按离线缩水；
>   2. **防“租约自杀”保底 4 席守卫（`C07` 方案 A · 方案 A2 极简版）**：生产网阶段 6 执行 `GRACEFUL_LEAVE` 或 `LEASE_EXPIRED` 移出时，结合阶段 3 通过 `0x11 NODE_BOND` 原子质押入册的新节点数 `|phase3_joins|` 逐个核验：若移出某节点将导致 `(active.len() - 1) + phase3_joins.len() < 4`，则暂缓移出并置 `0x01.leave_deferred = true`（停发其活跃奖励但保留其见证席位维持 `W = 4, Q = 3`），待其重连或新质押节点入册至 `≥ 5` 台后再移出；**强制罚没吊销（slash）永远立即移出，绝不受 4 席守卫阻挡**（若导致 `< 4` 台则按层级 3 安全停等）；
>   3. **全挂重启自动对齐 + 极端损毁原地复活、域上下文映射与 `0x02` 严格归属（解决 `C13 / A07` 方案 A）**：全网意外全挂后，节点陆续重启自动走 `0x74 WANT_BLOCK` 对齐到带合法 `FinalityCert` 的最高终局块 `H`，当为 `H + 1` 选出的原 `W` 名见证人中恢复 `≥ Q(W)` 台在线时即全自动续出 `H + 1`。若永久物理损毁至存活原见证人 `< Q(W)`（哪怕仅剩 1 台幸存机），链安全停在最后终局高度 `H` 绝不降格放行单机分叉；社区摇来新节点同步幸存机状态 `H` 后，由参与复活的 `≥ 4` 台运营者加载同一份公开链外 **`recovery.toml`**（6 字段规范元组 `[version = 1, network, prev_chain_hash, halt_block = H, halt_block_hash = header_hash[H], recovery_seeds]`，首次恢复 `prev_chain_hash = genesis_hash`，链式二次恢复 `prev_chain_hash = 上一轮 recovery_hash`；`recovery_seeds.len() ≥ 4`、严格升序唯一 `node_id`、唯一 `seed_pubkey`、全部 `node_id ∉ 0x03`、**且对任何在 `State[H]` 仍持有 `0x02` 退网锁仓的重返种子强制校验 `seed.reward_wallet == 0x02[node_id].reward_wallet` [否则拒载 `recovery.toml`，防换钱包劫仓！`A07` 方案 A]**、零管理员私钥），计算 **`recovery_hash = SHA256(CanonicalCBOR(["LMR_RECOVERY_V1", recovery_tuple]))`** 并 100% 互签 `0x60 GENESIS_READY(recovery_hash)`（按 `ignited_chain_hashes` 集合按次持久化，重启自动跳过）。**绝不篡改历史块 `H` 的 `Roster[H]` 与 4 棵根哈希**！
>      - **恢复域上下文统一映射表（`A07`）**：令 **`active_chain_hash(h)`** 在首次恢复前恒等于 `genesis_hash`，自第 `k` 次恢复的 `h ≥ halt_block_k + 1` 起切换为 `recovery_hash_k`：
>        - **恒留原始 `genesis_hash`（链基因永不变）**：`0x40 PEER_HELLO.genesis_hash`、`BlockHeader.genesis_hash`、`StateSnapshotManifest.genesis_hash`、`LMR_GOSSIP_TX_V1`、`LMR_GOSSIP_BLK_V1`；
>        - **按高度分段采用 `active_chain_hash(h)`**：其余 16 类共识、传输公告与交易 `SignDigest`（含 `0x11` 入册/PoP、`0x60..0x63 / 0x66`、`0x31..0x32`、`0x50 / 0x51 / 0x53 / 0x55 / 0x56`、`0x76 / 0x78`、`0x82 LMR_BLOCK_ANNOUNCE_V1`；不含恒锚原始 `genesis_hash` 的 `LMR_PEER_HELLO_V1`）及 `TxHeader.chain_context_hash` 域上下文均严格锚定当前段 `active_chain_hash`；
>        - **恢复过渡首块 `Block #(H + 1)` 交易边界**：旧域 `prev_chain_hash` 下签名的在途用户交易不得跨恢复边界进入 `Block #(H + 1)` 及后续块，且新域 `recovery_hash` 下的普通用户交易（`ledger_txs / executed_tx_refs / filed_disputes`）**一律须锚定 `block_ref ≥ H + 1`**（因此 `Block #(H + 1)` 为纯恢复过渡块，`executed_tx_refs = []`、`ledger_txs = []`、`filed_disputes = []`、`resolved_disputes = []`，确保所有新交易的 `Roster[H_ref]` 与 `recovery_hash` 100% 干净对齐，零 `Roster[H]` vs `recovery_view(H)` 歧义！）；
>        - **后加入节点分段恢复包 `recovery_bundle.cbor`**：公开随客户端/归档分发的 `Vec<RecoveryTuple>`（按 `halt_block` 严格递增且 `prev_chain_hash` 链式衔接），同步客户端在重放或检查点导入时加载同一 `recovery_bundle`，每遇 `h == halt_block_k + 1` 自动按 `recovery_view` 与 `recovery_hash_k` 分段切换。
>      - **只读 `recovery_view(H, recovery.toml)` 与 `Block #(H + 1)` 阶段 0**：将每条 4 元种子 `[auth_pubkey, seed_pubkey, reward_wallet, is_archive]`（派生 `node_id = derive_node_id(auth_pubkey)` 严格升序唯一、`seed_pubkey` 唯一）投影为标准 10 元 `0x01` 叶（原在册者保留原 `joined_block`，新种子 `joined_block = H`；统一设 `lease_until_block = H + params.lease_expiry_blocks`, `kernel_stack = "lean-cpp-4.36.0"`, `supported_foundations = active_foundations_at_H`, `supported_features = []`, `leave_deferred = false`）；`Block #(H + 1)` 的 `select_witnesses`、`proposer_bls_reveal` 与 `FinalityCert` 均按 `recovery_view(H, recovery.toml)` 与 `recovery_hash` 校验；阶段 0 执行确定性账目迁移（消失老节点 `0x32 → 0x02` [连同 `auth_pubkey` 4 元叶] 于 `H + 1 + D_eff` 解锁，保留既有 `0x33` 原叶；重返种子若有 `0x02` 则校验 `reward_wallet` 一致后迁回 `min(B, eff_cap)` 至 `0x32`、删 `0x02`，并将任何超额 `B - eff_cap > 0` 按当块生效 `(D_eff, W_eff)` 一次划入 `0x33` 打回该原 `reward_wallet`；刷新 `0x30.active_archives_sorted` 并清零 `audit_cursor` 与残留未终局 WAL）。
> - **跨轮精确状态转移表、极简 `0x65 WANT_PROPOSAL` 纯拉取与签前原子 WAL（Tendermint-Lite）**：
>   1. **所有投票签前原子 WAL**：见证人发出**任何** `PREVOTE` 或 `PRECOMMIT`（含 `Some(H)` 与 `NIL`）之前，**必须**先将 **`(h, r, step, voted_hash_opt, locked_round, locked_hash, locked_qc, locked_propose_frame_bytes)`** 原子 `fsync` 写入外部共识 WAL（持久化**完整的原提议人已签 `0x61` 帧原文**）；崩溃重启后以 SQLite 状态库最高已提交高度 `H_db` 裁决残留 WAL（`h ≤ H_db` 幂等清理，`h == H_db + 1` 按 WAL 恢复锁并仅允许重发同一票，绝不双签）。
>   2. **单次签票、`0x65 WANT_PROPOSAL` 纯拉取与锁更新唯一真值表**：`proposer(h, r) = witnesses[r % W]`；首提（`locked_qc == None`）须满足 `header.orig_round == r`、`header.body_hash == SHA256(CanonicalCBOR(body))` 且附完整 `evidence`；重提（`locked_qc == Some(qc)`）须逐字节原样重提被锁 `(header, body)`、满足 `header.orig_round ≤ qc.locked_round < r` 与 `qc.header_hash == SHA256(CanonicalCBOR(header))`，且 **`evidence` 允许为空 `[[], [], []]`**（因 `≥ Q(W)` `PrevoteQC` 已证明 `orig_round` 瞬时网络观测已通过法定见证核验）。
>      - **收到合法 `0x61(h, r, header, body, qc_opt)` 时 `PREVOTE(h, r)` 判定**：当且仅当 **`local_lock == None` 或 `local_lock.hash == H` 或 (`qc_opt == Some(qc) && qc.locked_round > local_lock.round`)** 时投 `Some(H)`（`H = header_hash`）；锁冲突则投 `NIL` 且**绝不降级或释放本地锁**；
>      - **收到未知 `header_hash` 的 `PREVOTE` / `PrevoteQC` 时极简 `0x65 WANT_PROPOSAL` 拉取（含 `rc15` `≥ f + 1` 早期见证者接力）**：若同轮出现两个不同 `H1 ≠ H2` 的合法 `PrevoteQC`，立即暂停高度 `h` 并报严重安全告警；否则若本机尚无 `SHA256(CanonicalCBOR(header')) == H'` 的完整提案原文：
>        - **早期接力（`r' == current_round` 且已收 `≥ W - Q(W) + 1` [`f + 1`] 份针对同一 `Some(H')` 的合法 `0x62 PREVOTE`）**：因 `f + 1 > f` 保证至少 1 名诚实见证人已验过该提案，立即按 Geo-RTT 由近及远向已签该 `Some(H')` 的见证人发送单包 **`0x65 WANT_PROPOSAL([h, r', H'])`**，消除大块跨洋丢包时直连提议人超时导致的 `Q - 1` 死锁；
>        - **满票兜底（`≥ Q(W)` `PrevoteQC`）**：早期接力与满 `Q` 拉取必须使用**相互独立的去重集合**——若早期接力拉取丢包，收齐 `≥ Q(W)` `PREVOTE` 时仍须重新向全量 `Q` 签者补拉；受请方命中本地缓存即同流原样回传 **`0x00 || Frame(0x61)`**（零额外双分支信封或 `formed_qc_opt` 嵌套包装！），未命中回 `0x01 NOT_FOUND`；收件方校验原 `0x61` 帧的 `LMR_BLOCK_PROPOSE_V1` 签名、`sender_id == witnesses[orig_frame.round % W]`、`SHA256(CanonicalCBOR(header')) == H'`、`header'.body_hash == SHA256(CanonicalCBOR(body'))` 并按下一条完成缺失 `0x70` 补齐与完整执行检查通过后，即结合本地已收齐的 `≥ Q(W)` `PREVOTE` 拼出 `qc'` 并单调更新 `local_lock = (r', H', qc', orig_propose_frame_bytes)` 写入 WAL，仅当 `r' == current_round` 且本轮尚未投 `PRECOMMIT(h, r')` 时签发 `PRECOMMIT(h, r', Some(H'))`；
>      - **超时推进（指数退避）、补拉跨轮隔离与绝不改签 `NIL`（闭合 `C1` 状态机）**：每个高度维护四个相互独立的持久状态：`seen_prevotes[r]`、`verified_proposals[H]`、`local_lock = (round, hash, qc, orig_0x61_bytes)`、`signed_precommit[r]`：
>        - 本轮超时 **`min(60 s, round_timeout_base × 1.5^r)`**（V1 基线 `round_timeout_base = 8 s`）前若尚未投 `PRECOMMIT(h, r)`（即使 `seen_prevotes[r]` 已够票但原 `0x61` 或缺失 `0x70` 仍在补拉未验完！），签发 `PRECOMMIT(h, r, NIL)` 推进至 `r + 1`（绝不阻塞换轮）；迟到补齐验证通过的 `0x61 + PrevoteQC` 若 `r' > local_lock.round` 仍可单调更新 `local_lock` 写入 WAL，但**禁止补签或改签已推进旧轮的票**；
>        - 若**已签非空 `PRECOMMIT(h, r, Some(H))`** 或持有任意 `local_lock` 推进至 `r + 1`，**严禁对 `(h, r, PRECOMMIT)` 改签 `NIL`**；
>        - **`0x62` 票集保存与跨轮复用**：见证人保存本高度各轮已验 `0x62 PREVOTE` 票集直至终局，支持向新轮提议人重放/补传以拼出 `PrevoteQC`（因 `0x65` 仅原样回传 `0x61` 原帧而不含票集）；按 `(tx_cid, cert_hash)` 复用仍被新轮候选需要的 `0x70` 拉取任务；
>        - **按 `f + 1` 门槛快进对齐轮次（Tendermint Algorithm 1 Line 55，闭合 M2.5 Seed-19 相位锁定活锁）**：若收到来自 **`≥ W - Q(W) + 1`**（即 `f + 1`：`W=4/5 → 2`, `W=7 → 3`, `W=10 → 4`, 单节点 Devnet `W=1 → 1`）名不同见证人的更高轮 `r_hi > r` 投票（`0x62 / 0x63`），立即快进至 `r_hi` 并重放已缓存的当轮提案与票集事件；该门槛严格大于 `f`（单独 `≤ f` 名拜占庭节点永不可诱导诚实节点跳轮）且 `≤ W - f - 1`（即使 `f` 台节点离线/作恶且 1 台诚实见证人重启落后 1 轮，其余诚实见证人仍必将其拉齐至同一轮次，杜绝 `≥ Q(W)` 门槛下的永久相位错位活锁），且快进绝不削弱或释放 WAL 中既有 `local_lock`。
>   3. **迟到终局证书与 `orig_round` 硬约束**：所有 `FinalityCert` 必须强制满足 **`header.orig_round <= finality_cert.round`**；在任意轮 `r` 收到同高度任意轮 `r'` 的合法 `FinalityCert` 立即停止投票，**补齐并校验完整 `(header, body)` 与 SQLite 原子提交通过后**才清理高度 `h` 的 WAL 并对外服务；若遇 `r == u32::MAX` 则原地停等不回绕；收到同高异值冲突 `FinalityCert` 立即暂停高度 `h` 并告警。
> - **首提与最宽重提联合帧预算硬红线（解决 `D04 / A1 / A3 / rc14` · 按 100% `ML-DSA-44` 精确重标定）**：
>   - `BlockHeader` 硬顶 **`≤ 512 B`**（V1 `BLS12-381` 最坏 `457 B`，常态 `433 B`），`BlockBody` 硬顶 **`≤ 4,177,408 B`**（`4 MiB - 16 KiB - 512 B`），两者之和恒 `≤ 4,177,920 B`（保证完整链上 `Block = [BlockHeader, BlockBody, FinalityCert]` 含最宽 V1 5 票 `ML-DSA-44` `FinalityCert` [`12,307 B`] 及 `u32::MAX` 轮号恒 **`≤ 4,190,173 B < 4 MiB`**，在 `ML-DSA-44` 缓存公钥下仍支撑 `~1,600` 笔纯转账/块）；
>   - **每块控制/审计单类硬顶（非可同时拉满之和！）**：`0x11` 新入册 `≤ 16`、`node_updates ≤ 512`、`archive_audits ≤ 256`（`params.max_archive_audits_per_block`，阶段 6a 切片严格读同一参数！）、`da_receipts ≤ 512`。因三类最坏 `ML-DSA-44` 证据同时拉满可超 `4.22 MB`（`4.22 MB + 3.98 MB > 8 MiB`），**构块必须边编码边预留字节、优先保障当轮控制/审计证据后再填用户交易，严禁假定各单类上限可同时塞满**（超额均确定性顺延至下块且不误罚，锁后重提绝不删减已承诺更新）；
>   - **`0x61` 预留 `16 KiB`（`16,384 B`）重提余量**：构块与见证人验块时，必须强制校验 **`len(0x61 body at round=0, locked_qc=None) ≤ 8,372,224 B`（`8 MiB - 16 KiB`）**——等价于同一 `(header, body, evidence)` 即使推进至 `round = u32::MAX` 且携带最宽 V1 5 票 `ML-DSA-44` `locked_qc`（增幅最大 `12,344 B < 16,384 B`），整帧正文依然严格 **`≤ 8,388,608 B (8 MiB)`**！（**LIP 升档联动硬约束**：未来 Track 2 LIP 若将 `W` 升档至 `7` [满票完整 `Block` 为 `4,195,093 B > 4 MiB`] 或 `10` [满票完整 `Block` 为 `4,202,473 B > 4 MiB`]，**必须同步调高 `max_block_finalized_bytes` [如 `4 MiB + 32 KiB` / `5 MiB`] 与 `repropose_reserve_bytes` [`32 KiB`]**；`0x82` 轻公告硬顶 `32 KiB` 已天然容纳 `BlockHeader + W=10 + 2 KiB` 内联无需再扩！）

#### `0x60 GENESIS_READY`（Mainnet / Testnet 创世种子或恢复节点同步起表，`MAX_FRAME_BYTES = 8 KiB`）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `genesis_hash` | `Hash32` | 创世哈希（或社会恢复检查点 `recovery_hash`；要求全体 `genesis_seeds` / `recovery_seeds` `100%` 互签一致 [4 种子时为 `4-of-4`] 后持久化点火标志并同步启动 `Block #1` / `Block #(H+1)`；节点重启见点火标志直接跳过 `0x60` 进入正常追块） |
| `seed_node_id` | `NodeId` | 创世种子 / 恢复种子 `32 B` 节点共识身份哈希 |
| `sig` | `AuthSig` | `seed_node_id` 对 `LMR_GENESIS_READY_V1` 的 `ML-DSA-44 / Ed25519` 签名 |

#### `0x61 BLOCK_PROPOSE`（`proposer(round) = witnesses[round % W]` → 全部见证人，`round = 0` @ `60s`，指数退避 `min(60 s, 8 s × 1.5^r)` 顺延 `round + 1`）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `block_height` | `u64` | 目标 `Block` 高度（须等于 `header.block_height`） |
| `round` | `u32` | 当前共识轮次（单调递增，每轮 `8s`） |
| `sender_id` | `NodeId` | 当轮提案者 `32 B` 共识身份（须严格等于 `witnesses[round % W]`） |
| `header` | `BlockHeader` | 不可变候选块头（**定长 16 字段，硬顶 `≤ 512 B`**；无锁首提须 `header.orig_round == round` 且 `header.body_hash == SHA256(CanonicalCBOR(body))`；若 `locked_qc` 非空，必须**逐字节原样重提**被锁 `(header, body)`） |
| `body` | `BlockBody` | 不可变候选块体（**9 字段，硬顶 `≤ 4,177,408 B` [`4 MiB - 16 KiB - 512 B`]**；须满足 `SHA256(CanonicalCBOR(body)) == header.body_hash`） |
| `locked_qc` | `Option<PrevoteQC>` | `[locked_round: u32, header_hash: Hash32, votes: Vec<[NodeId, AuthSig]>]`（`votes` 按 `witness_id` 升序去重且 `len >= Q(W)`；须满足 `header.orig_round <= locked_round < round` 且 `header_hash == SHA256(CanonicalCBOR(header))`） |
| `evidence` | `ProposeEvidence` | `[node_controls: Vec<NodeControlEnvelope> (0x31/0x32 updates≤512), archive_audits: Vec<ArchiveAuditProof> (≤ params.max_archive_audits_per_block [V1: 256]), da_receipts: Vec<DaReceipt> (≤512)]`；整帧须同时满足 `round=0` 空锁预算 `≤ 8,372,224 B`（留足 `16 KiB` 最宽 `ML-DSA-44` 重提余量，解决 D04）；离线重放信任由该块 `Q(W)` `FinalityCert` 背书的观测结果 |
| `sig` | `AuthSig` | `sender_id` 对 `LMR_BLOCK_PROPOSE_V1` 的签名 |

#### `0x62 BLOCK_PREVOTE`（Step 1 内存+WAL 锁块，`MAX_FRAME_BYTES = 8 KiB`）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `block_height` | `u64` | 目标 `Block` 高度 |
| `round` | `u32` | 共识轮次 |
| `header_hash` | `Option<Hash32>` | `Some(SHA256(CanonicalCBOR(header)))` 或 `null`（超时/锁冲突投 `NIL`） |
| `witness_id` | `NodeId` | 见证人 `32 B` 节点共识身份 |
| `sig` | `AuthSig` | `witness_id` 对 `LMR_PREVOTE_V1` 的签名 |

#### `0x63 BLOCK_PRECOMMIT`（Step 2 终局投票，`MAX_FRAME_BYTES = 8 KiB`）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `block_height` | `u64` | 目标 `Block` 高度 |
| `round` | `u32` | 共识轮次 |
| `header_hash` | `Option<Hash32>` | 仅当收集齐同 `(block_height, round, Some(header_hash))` `≥ Q(W)` 份 `PREVOTE` 锁块后投 `Some(header_hash)`，否则超时投 `null` 推进 `round + 1` |
| `witness_id` | `NodeId` | 见证人 `32 B` 节点共识身份 |
| `sig` | `AuthSig` | `witness_id` 对 `LMR_PRECOMMIT_V1` 的带算法标签签名 |

#### `0x64 LEDGER_TX_FORWARD`（RPC → 当块全部 $W$ 名见证人并发直发，`MAX_FRAME_BYTES = 16,400 B` [`16 KiB + 16 B`]）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `tx_header` | `TxHeader` | 直通账本/质押/立案交易（`PROOF_CHALLENGE / QED_TRANSFER / NODE_BOND / GOAL_SPONSOR / GOAL_COMMIT / DEVNET_AIRDROP`）；外层帧顶预留 `+16 B` 包裹 `msg_tag + tuple` 开销，确保任意合法顶格 `16,384 B` `TxHeader` 100% 无损转发；**并发投递全部 $W$ 名见证人**（换轮无缝接手，解决 P0-02 / B07 / A3） |

#### `0x65 WANT_PROPOSAL`（见证人 → 见证人极简纯拉取换轮提案，`MAX_FRAME_BYTES = 1 KiB`）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `block_height` | `u64` | 目标 `Block` 高度 |
| `round` | `u32` | 缺失提案所在共识轮次 |
| `header_hash` | `Hash32` | 缺失候选块头摘要（受请见证人命中本地已验原始 `0x61` 缓存时直接同流回写 **`0x00 \|\| Frame(0x61)`** [最大 `8 MiB`]，未命中回 `0x01 NOT_FOUND`；彻底移除双分支 `LOCK_SYNC` 信封与 `formed_qc_opt` 嵌套） |

#### `0x66 DOUBLE_SIGN_REPORT`（任意节点 → 当块全部 $W$ 名见证人极简双签举报，`MAX_FRAME_BYTES = 16 KiB`）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `witness_id` | `NodeId` | 双签见证人 `32 B` 共识身份（须满足 `witness_id ∈ select_witnesses(block_height)`，从 `0x01 / 0x02` 读取其缓存的 `auth_pubkey` 验签） |
| `block_height` | `u64` | 双签发生块高 |
| `round` | `u32` | 双签发生轮次 |
| `step` | `u8` | `1 = PREVOTE` \| `2 = PRECOMMIT` |
| `vote_a` | `Vote` | 首票（强制 `CanonicalCBOR(vote_a.header_hash) < CanonicalCBOR(vote_b.header_hash)`，NIL 与非空亦构成双签） |
| `vote_b` | `Vote` | 冲突次票 |
| `whistleblower_node_id` | `NodeId` | 举报节点 `32 B` 共识身份（50% 举报赏金锁定至其 `reward_wallet`，防打包人抢赏） |
| `whistleblower_sig` | `AuthSig` | `whistleblower_node_id` 对 `LMR_WHISTLEBLOWER_V1` 的带算法标签签名（直接落入 `BlockBody.double_sign_slashes`，零额外 `LMR_DISPUTE_V1` 外壳！） |

### 3.4 按需拉取、源码 DA 交付、归档审计与 S2d 实时块分片推拉（Tag `0x70..0x7A`；各包帧顶：`0x70..0x75 ≤ 8 MiB`，`0x76 ≤ 16 KiB`，`0x77 ≤ 256 KiB`，`0x78 ≤ 8 KiB`，`0x79 ≤ 320 KiB`，`0x7A req ≤ 1 KiB / resp ≤ 320 KiB`，解决 H07 & `rc13` S2d & `rc17` Sector PoRep）

#### `0x70 WANT_TX_RECORD` & `0x71 TX_RECORD_RESPONSE`（统一单跳补拉成功与驳回永久执行记录）
> 严格单跳禁递归；**全网所有 Archive 节点强制永久留存全部已入块交易的轻量 `TxExecutionRecord`（Confirm 与 Reject），保证从创世同步 100% 离线可重验**（彻底移除 `ConflictWitnessRecord` 双分支包装）。支持按 `[tx_cid, cert_hash_opt]` 拉取（终局重放必传确切 `cert_hash`；针对尚未入块的同块前置预确认依赖，允许 `cert_hash_opt = null` 发现候选记录并重验签名）；单帧响应超过 `8 MiB` 时提前截断并返回 **`0 < consumed_count ≤ refs.len()`**，要求已处理前缀 `refs[0..consumed_count]` 中每一项严格恰出现在 `records` 或 `missing` 之一（`has_more == (consumed_count < refs.len())`）。

| 包名 | 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- | :--- |
| `0x70 WANT_TX_RECORD` | `refs` | `Vec<[Hash32, Option<Hash32>]>` | `1..=64` 项 `[tx_cid, cert_hash_opt]` |
| `0x71 TX_RECORD_RESPONSE` | `records` | `Vec<TxExecutionRecord>` | 按请求顺序直接返回已命中的 `TxExecutionRecord`（总编码 `≤ 8 MiB`） |
| | `missing` | `Vec<[Hash32, Option<Hash32>]>` | 已处理前缀内本地未命中的精确请求键列表（调用方回退下一邻居或归档节点） |
| | `consumed_count` | `u16` | `1 ..= refs.len()`，本次响应已处理的 `refs` 前缀数量（含命中与缺失；调用方从 `refs[consumed_count..]` 稳定续拉） |
| | `has_more` | `bool` | 是否因单帧 `8 MiB` 上限提前截断（恒等于 `consumed_count < refs.len()`） |

#### `0x72 WANT_SOURCE` & `0x73 SOURCE_RESPONSE`（原始 `.lean` 内容与挑战证据拉取）
| 包名 | 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- | :--- |
| `0x72 WANT_SOURCE` | `tx_cid` | `Hash32` | 目标交易 ID |
| | `blob_index` | `u16` | 对应 `tx_header.content_manifest` 下标（精确定位多子题与 `0x02` `role = 5` 挑战证据；已移除 `0xFFFF` 哨兵！） |
| `0x73 SOURCE_RESPONSE` | `tx_cid` | `Hash32` | 目标交易 ID |
| | `blob_index` | `u16` | 对应清单下标 |
| | `blob_zstd` | `Option<Bytes>` | **统一放宽至单帧无字典 Zstd `≤ 256 KiB + 512 B`（`262,656 B`，解压窗 `≤ 512 KiB`）**——兼容高压缩入网后归档按 `level = 3` 重压回传；对端知晓该索引但已剪枝未存正文时返回 `0x00 \|\| 0x73(null)`，完全无索引时返回外层 `0x01 NOT_FOUND` |

#### `0x74 WANT_BLOCK` & `0x75 BLOCK_RESPONSE`（历史块、创世与创世题池同步，解决 `N02`）
| 包名 | 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- | :--- |
| `0x74 WANT_BLOCK` | `from_block` | `u64` | 起始 `Block` 高度（当 `want_genesis == true` 时先返创世专页） |
| | `max_count` | `u16` | `1..=100` 块（受单帧 `8 MiB` 软截断约束） |
| | `want_genesis` | `bool` | **创世专页防超帧规则（解决 `N02`）**：为 `true` 时，`0x75` **仅交付 `genesis_cbor`（硬顶 `≤ 128 KiB`）与 `genesis_goals_zstd`（`≤ 1 MiB`），`blocks` 固定为 `[]`、`has_more = true`**；后续页置 `want_genesis = false` 并严格要求 `has_more == true` 时 `blocks.len() >= 1` |
| `0x75 BLOCK_RESPONSE` | `genesis_cbor` | `Option<Bytes>` | 创世配置规范 CBOR（`≤ 128 KiB`，校验 `SHA256 == genesis_hash`） |
| | `genesis_goals_zstd` | `Option<Bytes>` | 伴随创世题池包（`≤ 1 MiB`，校验 Merkle 根 == `genesis_goals_merkle_root`） |
| | `blocks` | `Vec<Block>` | 连续终局块列表（每块含 `[BlockHeader, BlockBody, FinalityCert]`；总计 `≤ 8 MiB`，保证单帧至少装下 1 个满载 `4 MiB` 区块） |
| | `has_more` | `bool` | 是否仍有后续创世外区块或因单帧上限提前截断 |

#### `0x76 ARCHIVE_AUDIT_PROOF`（Archive → 全部 $W$ 名见证人，`MAX_FRAME_BYTES = 16 KiB`，每周期 `block_height % params.archive_audit_interval_blocks == 0` 执行，热节点 `0.05 ms` 独立零 ZK 验片，解决 `P0-07 / C12 / N05 / rc17 抗空盘代理与同盘女巫`）
> **确定性 `ArchivableList` → 固定 `32 MiB` Sector 切分与双模抽检规则（`rc17`）**：
> - 历史可归档对象集合 **`ArchivableList[block_height - 1]`**（与 `SPEC-03 §2.3` 100% 同构）按 `(included_block ASC, list_kind ASC [1=executed_PASS, 2=filed_disputes_role5], item_index ASC, blob_index ASC)` 严格只追加：纳入截至 `block_height - 1` 全部 **`PASS`（`0x80`）** 交易的 `content_manifest` 附件及 `filed_disputes` 中带 `role = 5` 证据附件的 `0x02 PROOF_CHALLENGE`，**严格排除全部拒单 `0x81`**；
> - 每一对象 `m` 占据 `c_m = ceil(m.raw_bytes / 4096) ∈ 1..=64` 个连续 **`4 KiB` 分片槽位**；令截至高度 `H` 的总槽位数为 `C_total(H) = ∑ c_m`，已完成完整 Sector 数为 `S_complete(H) = floor(C_total(H) / params.seal_sector_chunks)`（主网 V1 `seal_sector_chunks = 8_192` 精确对应 `32 MiB` = `1_048_576` 个 `32 B` DRG 节点）；
> - **宽限期与强制封存前沿 `S_required(h)`**：令 `S_required(h) = 0`（若 `h ≤ 1 + params.seal_grace_blocks`），否则 **`S_required(h) = S_complete(h - 1 - params.seal_grace_blocks)`**（主网 `seal_grace_blocks = 10` 块 = `10 min`，充分覆盖 `~2.5 min` 单核顺序封存与 `0x32` 心跳上链）。
> - **零 ZK 节点专属封存算法（DRG + Sloth-256 · `#![no_std]` 纯算术、32 B 节点 1:1 零哈希压缩绕过）**：
>   - 每个 Sector `s ∈ 0 .. S_complete` 由连续 `seal_sector_chunks` 个 `4 KiB` 槽位组成，每个槽位右补 `0x00` 至 `4,096 B` 后切片为 `128` 个 `32 B` 原始块 `raw_k`（`k ∈ 0 .. N - 1`, `N = seal_sector_chunks × 128`）；
>   - **深度鲁棒图父节点 `drg_parents(s, k)`**：`k == 0` 为空 `[]`；`k ≥ 1` 固定为 4 父 `[p0, p1, p2, p3]`，其中 `p0 = k - 1`（锁死满深度串行链），`j ∈ {1, 2, 3}` 按对数均匀桶推导：`h = SHA256("LMR_SEAL_DRG_V1" || u64_be(s) || u32_be(k) || u8(j))`，令 `max_b = 31 - leading_zeros(k)`、`b = u32_be(h[0..4]) % (max_b + 1)`、`lo = 1 << b`、`hi_excl = min(1 << (b + 1), k + 1)`、`dist = lo + (u32_be(h[4..8]) % (hi_excl - lo))`、`p_j = k - dist ∈ [0, k - 1]`；
>   - **节点专属掩码**：`mask_k = SHA256("LMR_SEAL_MASK_V1" || archive_node_id || u64_be(s) || u32_be(k) || X_{p0} || X_{p1} || X_{p2} || X_{p3})`（`k == 0` 省略父字节）；
>   - **全双射 Sloth-256 编码（最大 256-bit Crandall 素数 `p = 2^256 - 189 ≡ 3 (mod 4)`，`(p+1)/4 = 2^254 - 47`）**：令 `z = u256_be(raw_k XOR mask_k)`；若 `z ≥ p` 原样返回（概率 `189 / 2^256` 保证 256-bit 全双射无异常）；否则连续 `L = params.seal_sloth_rounds` 轮（主网 V1 `L = 20`）：算 `r = z^{(p+1)/4} mod p`，若 `r^2 mod p == z`（二次剩余）取偶根（`r` 若偶 else `p - r`），否则取奇根（`r` 若奇 else `p - r`），输出 `X_k = to_be_bytes(z)`。反向解码 `sloth256_decode(y, L)` 仅做 `L` 次模平方（奇根取 `p - s mod p`、偶根取 `s`），**比编码快 ~350 倍**（单核整 Sector 封存 `~150 s > 60 s` 出块窗，单核全 Sector 还原仅 `~0.43 s ≈ 75 MiB/s`，热见证人单页验真仅 `~3 µs`！）；
>   - **Sector Merkle 根与总根**：Sector `s` 的叶子哈希为 `SHA256(0x00 || u32_be(k) || X_k)`（扁平规范二叉树，奇数叶上提）得 `sector_root_s`；总根 `replica_super_root` 以 `SHA256(0x00 || u64_be(s) || sector_root_s)` 对 `s = 0 .. sealed_sectors - 1` 扁平求根并经 `0x32` 写入 `0x07 || node_id`。
> - **抽签与双模核验（`d = SHA256(CanonicalCBOR(["LMR_AUDIT_DRAW_V1", block_seed(block_height - 1), archive_node_id]))`）**：
>   1. 若 `ArchivableList[h - 1]` 为空：跳过审计，`audit_slice` 全员默认通过；
>   2. 若 `S_required(h) == 0`（**模式 0 · 日内未满首 Sector 明文尾抽检**）：`item_idx = u64_be(d[0..8]) % len(ArchivableList)`，`chunk_idx = u64_be(d[8..16]) % ceil(item.raw_bytes / 4096)`，强制 **`seal_proof_opt == null`**，仅验 `chunk_bytes` 与 `chunk_root`；
>   3. 若 `S_required(h) ≥ 1`（**模式 1 · 强制 DRG + Sloth-256 封存抽检**）：归档节点在 `S[h - 1]` 必须存在 `0x07 || archive_node_id` 且 **`sealed_sectors ≥ S_required(h)`**；导出 `sector_id = u64_be(d[0..8]) % S_required(h)`、`node_index = u64_be(d[8..16]) % (seal_sector_chunks × 128)`、`global_chunk_idx = sector_id × seal_sector_chunks + (node_index / 128)`，确定性反查 `(item, chunk_idx)`；强制 **`seal_proof_opt == Some(sp)`**，热见证人独立验明：① `sector_root` 属于 `0x07.replica_super_root`；② `X_k` 及全部 `drg_parents(sector_id, node_index)` 属于 `sector_root`；③ `chunk_bytes` 属于 `item.chunk_root`；④ **`sloth256_decode(X_k, seal_sloth_rounds) == (raw_k XOR mask_k)`**！任何空盘外挂、借用他机答案或假封存根均当场拒收并踢出 `final_active_archives`。
>
> | 字段 | 类型 | 硬约束 / 说明 |
> | :--- | :--- | :--- |
> | `block_height` | `u64` | 须满足 `block_height % params.archive_audit_interval_blocks == 0` |
> | `archive_node_id` | `NodeId` | 归档节点 `32 B` 共识身份 |
> | `target_tx_cid` | `Hash32` | 确定性抽中的历史交易 ID |
> | `blob_index` | `u16` | 确定性抽中的清单下标（精确定位多 `role = 4` 子题与 `role = 5` 挑战证据） |
> | `content_role` | `u8` | 确定性抽中的内容角色（`1..=6`，作为强冗余核验项） |
> | `chunk_index` | `u32` | 确定性抽中的 `4 KiB` 分片序号 |
> | `chunk_bytes` | `Bytes` | `1..=4,096 B` 指定分片原始规范字节 |
> | `merkle_proof` | `Vec<Hash32>` | `≤ 6` 项，证明 `chunk_bytes` 属于已承诺的 `chunk_root` |
> | `seal_proof_opt` | `Option<SealAuditProof>` | `S_required(h) == 0` 时必为 `null`；`S_required(h) ≥ 1` 时必为 `Some([sector_id: u64, node_index: u32, sector_root: Hash32, sector_super_proof: Vec<Hash32>, sealed_node: Hash32, sealed_node_proof: Vec<Hash32>, parent_nodes: Vec<[Hash32, Vec<Hash32>]>])`（`parent_nodes` 在 `node_index == 0` 时为 `0` 项，`≥ 1` 时固定 `4` 项对应 `[p0..p3]`） |
> | `sig` | `AuthSig` | `archive_node_id` 对 `LMR_AUDIT_PROOF_V1` 的带算法标签签名 |

#### `0x77 DA_PUSH_SOURCE` & `0x78 DA_RECEIPT`（源码归档交付闭环，解决 `P0-07 / B05 / H03 / C12 / N02`）
> 率先聚合发出 `0x80 COMMITTEE_CONFIRM` 的委员会成员（及转发 RPC）同步通过双向 QUIC 流将涉及源码归档的全部 `blobs` 推送给花名册中随机 3 台在线归档节点（或全部可用归档）；归档节点流式解压逐项核对 `content_manifest` 的 `cid` 与 `chunk_root` 并验证对应 `0x80` 合法后原子落盘，**在同条 `0x77` 双向流内仅回写 1 次响应**（`0x00 || Frame(0x78)`，若在短暂等待窗 `2s` 内仍未见 `0x80` 则入有界暂存池并单次回 `0x01 NOT_FOUND` 结束该流，后续由重试或 `0x78` 异步推送交割，解决 `N02`），同时将 `0x78` 异步直推当块全部 $W$ 名见证人。未收到直推的其他归档节点在看到 `0x80 / 0x82` 后，立即通过 `0x72 WANT_SOURCE` 从已签收归档节点或签票 Checker 的热缓存补齐副本。令 **`M_arch = (active_archives[h-1] \ slashed_phase2).len()`**（在册有效质押归档节点台数，与 `BlockBody.da_confirmed_txs`、`SPEC-01 §6.1` 及 `SPEC-03 §2.2` 100% 一致，解决 `C12 / B04`）：当 `M_arch == 0` 时不可确认 DA；当 `M_arch ≥ 1` 且单笔交易收齐 **`≥ min(params.da_required_copies, M_arch)`**（V1 `da_required_copies = 2`）份来自 `active_archives[h-1] \ slashed_phase2` 且 `archive_node_id` 互异的合法 `0x78 DA_RECEIPT` 时，提议人将该 `tx_cid` 写入 **`BlockBody.da_confirmed_txs`**（首次达标写入后绝不重复写入，**零有效归档副本绝不启动大额不可逆放款**！）。

| 包名 | 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- | :--- |
| `0x77 DA_PUSH_SOURCE` | `tx_header` | `TxHeader` | 附带已签轻头（解决 `0x77` 先于 `0x80` 到达时的清单校验先后倒置，解决 H06！） |
| | `blobs` | `Vec<[u16, Bytes]>` | `[blob_index, blob_zstd]` 列表（按 `tx_header.content_manifest` 下标对应，整帧编码 `≤ 256 KiB`） |
| `0x78 DA_RECEIPT` | `tx_cid` | `Hash32` | 目标交易 ID |
| | `manifest_hash` | `Hash32` | `SHA256(CanonicalCBOR(tx_header.content_manifest))`（单张签收原子覆盖整笔交易全部附件，解决 H03） |
| | `archive_node_id` | `NodeId` | 签收归档节点 `32 B` 共识身份 |
| | `sig` | `AuthSig` | `archive_node_id` 对 `LMR_DA_RECEIPT_V1` 的带算法标签签名 |

#### `0x79 BLOCK_SHARD_PUSH` & `0x7A BLOCK_SHARD_SYNC`（`rc13/rc14` S2d 实时终局块体 `16+4` Cauchy RS-FEC 条带 0.5-RTT 推拉，Lane 0）
> **设计动机与确定性 RS-FEC 编码契约（经 16 节点真实 QUIC 与 3,000 节点严苛全球网实证，见 `experiment.md §9`）**：为消除 `4 MiB` 全块 Gossip 在 `40 Mbps` 家宽与 `500–1,000 ms` 跨洲丢包链路上的队列膨胀与多倍重传放大，同时绕开纯拉取协议每跳 `1.5 RTT` 与末片长尾 straggler 瓶颈，终局块的实时传播拆分为 **`0x82 BLOCK_FINALIZED_ANNOUNCE`（`TopicId_blk ≤ 32 KiB`，直接内嵌 `433–457 B` `BlockHeader` + `FinalityCert`！）+ `0x79 / 0x7A` `BlockBody` 分片推拉（`/lemmarium/wire/1` Lane 0）**。**轻客户端仅收 `0x82` 即刻拿到完整 `BlockHeader` 与 4 棵最新状态根，完全无需拉取任何 `BlockBody` 字节！**
> - **唯一确定性分片映射（`raw = CanonicalCBOR(BlockBody)`，`L = raw.len() ∈ 1..=params.max_block_body_bytes` [V1 `4,177,408 B`]）**：
>   1. **`fec_scheme = 0 (RAW_SINGLE_SHARD)`**：当且仅当 **`L ≤ 262_144`（`256 KiB`）** 时强制使用；`k = 1, r = 0`，唯一分片 `shard_0 = raw`（零填充）。若 `L ≤ 2_048`，`0x82` 允许直接填充 `inline_body_opt = Some(raw)` 实现 `0` 额外跳数到达；
>   2. **`fec_scheme = 1 (RS_GF256_256K)`**：当且仅当 **`L ≥ 262_145`** 时强制使用；令 **`k = ceil(L / 262_144) ∈ 2..=16`**、**`r = ceil(k / 4) ∈ 1..=4`**（总片数 `n = k + r ∈ 3..=20`，冗余 `25%`；满载 `4,177,408 B` `BlockBody` 恒为 `16 + 4 = 20` 片、精确 `261,088 B/片`、零填充字节！）、**`shard_size = ceil(L / k) ∈ 131_073..=262_144`**（最多在 `raw` 末尾补 `0..=15` 个 `0x00` 字节至 `k × shard_size`）；
>   3. **逐字节唯一系统 Cauchy 编码矩阵（`GF(2^8)` 本原多项式 `x^8 + x^4 + x^3 + x^2 + 1 = 0x11D`）**：数据片 `0..k-1` 为 `padded[j × shard_size .. (j + 1) × shard_size]`；校验片 `k + p`（`p ∈ 0..r-1`）的第 `b` 字节严格定义为 $\text{parity}_p[b] = \bigoplus_{j=0}^{k-1} M_{p,j} \otimes \text{data}_j[b]$，其中 $M_{p,j} = ((k + p) \oplus j)^{-1} \in GF(2^8)$（因 $k + r \le 20 < 256$ 且 $k + p > j$，所有 $M_{p,j}$ 非零且任意 $k \times k$ 子矩阵满秩，任意 `k` 片均可唯一线性解码还原 `padded`）。解码方必须同时校验末尾填充字节全为 `0x00` 与 **`SHA256(padded[0..L]) == header.body_hash`**，随即重建全量 `k + r` 片并对外服务；
> - **0.5-RTT 条带直推、抗毒化与回退规则**：
>   1. **Wave 1 提议人条带播种**：形成 `FinalityCert` 后，提议人立即向 `TopicId_blk` 播发 `0x82`，同时将 `k + r` 片以轮询条带方式经 `0x79`（首片可附 `announce_opt` 消除等待 `0x82` 竞态）并发推送给直连邻居（提议人上行固定 `~1.25×` 块体体积，与全网节点数 $N$ 无关！）；
>   2. **先验再存再转（防分片毒化）**：接收 `0x79` 时必须先验明合法 `0x82`（来自缓存或 `announce_opt`，校验 `FinalityCert` 对 `header_hash` 验签 + `announce_signer_id ∈ witnesses(h)` + `LMR_BLOCK_ANNOUNCE_V1`）并校验 `SHA256(shard_bytes) == shard_hashes[shard_index]`，不符立即回 `0x02 INVALID_MSG` 丢弃；合法新片立即直推给 `1..=2` 个低 RTT 且尚未广播持有该片的直连邻居（Cut-Through 0.5-RTT 级联），并在收到首片、每增 `3` 片及 RS 重建完成时向邻居发轻量 `0x7A(mode=1 HAVE)`；
>   3. **有界区域优先拉补与 `f = 1` 拜占庭防毒化（`rc15` M3 真实 QUIC 实证标定）**：每台节点对同一 `(block_height, header_hash)` 最多并行维护 `2` 个由不同 `witnesses(h)` 签发的不同 `shard_set_id = SHA256(CanonicalCBOR([body_cbor_len, fec_scheme, shard_hashes]))` 缓冲（优先采纳 `≥ 2` 位见证人共同背书或 `orig_proposer_id` 签发集合；任意诚实见证人检测到冲突或 `500 ms` 静默即补发真实 `0x82`），并维护有界 `pending_peer_have` 缓冲早于 `0x82` 抵达的 `0x7A(mode=1 HAVE)` 位图；由 **`100 ms` 定时 + `0x7A(HAVE)` 事件驱动**经 `0x7A(mode=2 WANT_SHARD)` 补拉，遵循 **非提议者同区近邻（`RTT ≤ 250 ms`）优先 → 非提议者跨洲 → 最后才回落提议者**（同层内随机扰动防共振，**严格遵守 `peer_backoff_until`**，彻底消除死节点触发的提议者雪崩），控制 **每邻居并发 `= 1`**（横向扇出给不同近邻避免同连接头阻塞）、**本机总在途拉片窗 `≤ 6`**、**全局并发上传槽 `max_shard_upload_slots = 8`**（服务端须持有上传信号量直至 QUIC 流排空/对端 `stopped()` 或 `4 s` 上限，超载回 `0x03 BUSY_OR_FULL`）；若单高拼装超过自适应兜底门槛（推荐 `max(6 s, 6 × median_rtt)`）且 `h_local < max_seen_peer_height` 仍未凑齐 `k` 片，自动降级为 `0x74 WANT_BLOCK(h, 1, false)` 兜底（一旦通过 `0x74` 落块须立即将对应高度的 S2d 状态标记完成，杜绝僵尸分片拉取）。

| 包名 | 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- | :--- |
| **`0x79 BLOCK_SHARD_PUSH`**<br>*(Lane 0 · `≤ 320 KiB` · 单字节回执 `0x00..0x04`)* | `block_height` | `u64` | 目标终局块高度（仅对 `H_local + 1` 或近窗 tip 有效） |
| | `header_hash` | `Hash32` | 目标 `BlockHeader` 摘要 `SHA256(CanonicalCBOR(header))`（唯一锁定 `header` 及 `header.body_hash`） |
| | `shard_index` | `u8` | 分片编号 `0 ..< k + r`（`0..=19`） |
| | `shard_bytes` | `Bytes` | `BlockBody` 分片原始字节（`1 ..= 262_144 B`；须满足 `SHA256(shard_bytes) == shard_hashes[shard_index]`） |
| | `announce_opt` | `Option<BlockFinalizedAnnounce>` | 可选随片搭车的完整 `0x82` 轻公告（消除 `0x79` 早于 `0x82` 抵达时的等待；已有缓存的复推置 `null`） |
| **`0x7A BLOCK_SHARD_SYNC`**<br>*(Lane 0 · 请求 `≤ 1 KiB` / 响应 `≤ 320 KiB`)* | `mode = 1 (HAVE)` | `[1, block_height: u64, header_hash: Hash32, have_bitmask: u32]` | 位图通告：第 `i` 位为 `1` 表示本机持有已验真的 `shard_i`（高 `32 - (k + r)` 位必为 `0`）；接收方回单字节 `0x00` |
| | `mode = 2 (WANT_SHARD)` | `[2, block_height: u64, header_hash: Hash32, shard_index: u8]` | 精准单片补拉：命中返回 `0x00 \|\| Frame(0x79, announce_opt = null)`，缺失返 `0x01 NOT_FOUND`，上传槽满返 `0x03 BUSY_OR_FULL` |

---

## 4. 通道四：`iroh-gossip` 双隔离全局广播包（Tag `0x80..0x82`）

### 4.1 统一自包含执行记录 `TxExecutionRecord`（承载 `0x80 COMMITTEE_CONFIRM` 与 `0x81 COMMITTEE_REJECT`）
> **终极统一（解决 P0-03 / P0-04 / P0-05）**：无论通过（`0x80`）还是确定性驳回（`0x81`），广播包与 `WANT_TX_RECORD` 均采用同一可独立验签的 `TxExecutionRecord`！
> - `cert_hash = SHA256(CanonicalCBOR(outcome_cert))` **精确锁死选定证书及精确分账 Checker 集合**（收款人集合 = `outcome_cert.attestations` 按 `checker_node_id` 升序的全体签名者，零多版本歧义！）。

| 结构 | 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- | :--- |
| **`CommitteeAttestation`** | `checker_node_id` | `NodeId` | 签名 Checker `32 B` 节点共识身份 |
| | `nonce` | `Hash32` | `COMMIT` 阶段随机盐（**第三方可直接重建 `LMR_REVEAL_V1` 签名输入！**） |
| | `heartbeats_raw` | `u64` | 原始总心跳计数 |
| | `sig` | `AuthSig` | `checker_node_id` 对 `LMR_REVEAL_V1` 的带算法标签签名 |
| **`CommitteeOutcomeCert`** | `attempt` | `u8` | 达成共识的派单轮次 |
| | `outcome` | `CommitteeOutcome` | 公共确定性结论（含 `tx_cid`, `block_ref`, `verdict_kind`, `reject_kind`, `verdict_hash`, `stub_cid`, `goal_match`, `matched_decl`, `used_dep_cids`, `transitive_axioms`, `exported_decls`） |
| | `attestations` | `Vec<CommitteeAttestation>` | 按 `checker_node_id` 升序去重的 `≥ required_votes` 份合法签名 |
| **`TxExecutionRecord`**<br>*(用于 `0x80` / `0x81` / `0x71`)* | `tx_header` | `TxHeader` | **完整带钱包签名的轻头（`Ed25519` ~250 B / `ML-DSA-44` 缓存公钥 ~2.56 KiB）**：全网离线节点永久独立验证扣费授权与 4 类编译动作全部输入，**绝不附带失败 `.lean` 源码** |
| | `outcome_cert` | `CommitteeOutcomeCert` | 委员会终局签名证书（`cert_hash = SHA256(CanonicalCBOR(outcome_cert))`） |
| | `stub_lean_zstd` | `Option<Bytes>` | 仅 `0x01 / 0x03` 通过时非空（**解压规范原文 `≤ 65,536 B [64 KiB]`、单帧 Zstd 压缩体 `≤ 66,048 B [64 KiB + 512 B]` [解决 `L04`]**，且 `SHA256(raw) == outcome.stub_cid`）；其余或驳回为 `null` |
| | `goal_statements_zstd` | `Vec<Bytes>` | 仅 `0x20 GOAL_CREATE`（1 项）或 `0x22 GOAL_DECOMPOSE`（`2..=32` 项）通过时非空（总压缩 `≤ 32 KiB`、逐项核对 `tx_header.content_manifest` 中对应 `cid`），供任意节点离线重放建题/拆题并直接缓存题面！其余为 `[]` |

- **`0x80 COMMITTEE_CONFIRM`**：载荷即 `TxExecutionRecord`（要求 `outcome.verdict_kind == 1`，总编码硬顶 **`≤ 256 KiB`**，最坏 9 份 `ML-DSA-44` 签实测 `~138 KiB`，解决 B06）；
- **`0x81 COMMITTEE_REJECT`**：载荷即 `TxExecutionRecord`（要求 `outcome.verdict_kind == 2`, `stub_lean_zstd == null`, `goal_statements_zstd == []`，总编码硬顶 **`≤ 64 KiB`**，最坏 9 份 `ML-DSA-44` 签实测 `~41.2 KiB`，正常 3 签约 `~10 KiB`，解决 B06）。

### 4.2 `0x82 BLOCK_FINALIZED_ANNOUNCE`（`TopicId_blk ≤ 32 KiB`）与 `BlockHeader` / `BlockBody` 分离结构（`rc14`）

#### 实时广播轻公告 `0x82 BLOCK_FINALIZED_ANNOUNCE`（8 字段定长 CBOR 元组 · 硬顶 `≤ 32 KiB` · `TopicId_blk` Lane 0）
> 实时出块后经 `TopicId_blk` 广播轻量终局公告 `0x82`，**直接内嵌定长 `BlockHeader`（`433–457 B`）与 `FinalityCert`**（`W = 5` `ML-DSA-44` 20 片实测 `15,913 B < 16 KiB`、`W = 10` + `2 KiB` 内联实测 `29,615 B < 32 KiB`，`iroh-gossip` 队列恒定 `1 MiB/peer = 5 MiB/node`）；轻客户端与未来递归共识 ZK 证明者收到 `0x82` 即刻验完 `FinalityCert` 并拿到最新 4 棵状态根，全节点另通过 §3.4 `0x79 / 0x7A` RS-FEC 条带 0.5-RTT 推拉或 `inline_body_opt` 获取 `BlockBody`。

| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `header` | `BlockHeader` | 不可变定长 16 字段块头（`≤ 512 B`，已内含 `block_height`、`prev_block_hash`、`body_hash`、4 棵状态根与下一块费率/种子缓存；记 `header_hash = SHA256(CanonicalCBOR(header))`） |
| `body_cbor_len` | `u32` | `1 ..= params.max_block_body_bytes`（V1 `4,177,408 B`），`CanonicalCBOR(BlockBody)` 精确原始字节数 |
| `fec_scheme` | `u8` | `0 = RAW_SINGLE_SHARD`（当且仅当 `body_cbor_len ≤ 262_144`：`k=1, r=0`）；`1 = RS_GF256_256K`（当且仅当 `body_cbor_len > 262_144`：`k = ceil(len / 262_144) ∈ 2..=16`, `r = ceil(k / 4) ∈ 1..=4`） |
| `shard_hashes` | `Vec<Hash32>` | 长度严格等于 `k + r`（`1..=20`）；每项为 `BlockBody` 对应数据/校验片的 `SHA256(shard_i)` |
| `finality_cert` | `FinalityCert` | `[round: u32, precommits: Vec<[NodeId, AuthSig]>]`（与链上 `Block.finality_cert` 100% 同构，`≥ Q(W)` 合法 `LMR_PRECOMMIT_V1(header.block_height, round, Some(header_hash), witness_id)` 签名） |
| `announce_signer_id` | `NodeId` | 公告签发者，**必须属于 `select_witnesses(Roster[h - 1], block_seed[h - 1], h)`**（通常为 `orig_proposer_id` 或率先集齐 `FinalityCert` 的见证人） |
| `announce_sig` | `AuthSig` | `announce_signer_id` 对 `LMR_BLOCK_ANNOUNCE_V1([header.block_height, header_hash, body_cbor_len, fec_scheme, shard_hashes])` 的签名（彻底杜绝非见证人女巫伪造分片清单毒化 Gossip！） |
| `inline_body_opt` | `Option<Bytes>` | 可选小块体零跳快通道：仅当 `body_cbor_len ≤ 2_048` 时允许内联完整 `CanonicalCBOR(BlockBody)`（校验 `len == body_cbor_len && SHA256 == header.body_hash`，收到即成块无需 `0x79/0x7A`）；当 `body_cbor_len > 2_048` 时**必须为 `null`** |

#### 链上持久化与历史同步结构 `Block`（3 元元组 `[header, body, finality_cert]` · 用于 `0x74/0x75` 与归档 · 硬顶 `≤ 4 MiB`）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `header` | `BlockHeader` | 不可变定长 16 字段块头（**硬顶 `≤ 512 B`**，`header_hash = SHA256(CanonicalCBOR(header))` 为唯一区块哈希；`header.body_hash == SHA256(CanonicalCBOR(body))`） |
| `body` | `BlockBody` | 不可变 9 字段块体（**硬顶 `≤ 4,177,408 B` [`4 MiB - 16 KiB - 512 B`]**） |
| `finality_cert` | `FinalityCert` | `[round: u32, precommits: Vec<[NodeId, AuthSig]>]`（按 `witness_id` 原始字节严格升序去重的 `≥ Q(W)` 份 `BLOCK_PRECOMMIT(header.block_height, round, Some(header_hash))` 签名；收到同 `(block_height, header_hash)` 的另一合法证书幂等忽略且**绝不影响任何状态根 [B01]**，收到不同 `header_hash` 的双终局证书立即暂停推进并告警！） |

#### 不可变定长块头 `BlockHeader`（16 字段 · V1 最坏 `457 B ≤ 512 B` · 轻客户端与递归共识 ZK 唯一最小验真单元）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `genesis_hash` | `Hash32` | 创世哈希（已唯一锚定 `network`；社会恢复后恒留原始创世哈希） |
| `block_height` | `u64` | 单调递增 `Block` 高度（逻辑周期固定由 `epoch(h) = h / params.blocks_per_epoch` 导出，主网恒定 `1,440 Blocks = 1 Epoch`） |
| `prev_block_hash` | `Hash32` | 上一终局块 `header_hash`（`Block #1` 指向创世状态锚定哈希 `genesis_state_hash`） |
| `orig_proposer_id` | `NodeId` | 首次组装此候选块的提议见证人 `32 B` 共识身份（打包费始终归属 `orig_proposer_id`，换轮重提绝不变更！） |
| `orig_round` | `u32` | 首次组装此候选块的轮次（须满足 `orig_proposer_id == witnesses[orig_round % W]`） |
| `timestamp_utc` | `UnixSec` | **共识确定性严格递增 + 见证人本地未来时钟护栏（防长停机/社会恢复后伪造旧时间戳！）**：`block_height == 1` 时须满足 `timestamp_utc ≥ 1_700_000_000`；`block_height ≥ 2` 时共识确定性仅锁 **`timestamp_utc > prev_timestamp`**（允许全网停机数小时或社会恢复后首块直接对齐真实 UTC 时间），防未来时间戳跳变由见证人投票时按本机时钟校验 **`timestamp_utc ≤ local_wall_clock_utc + 120`**（超前 > 2m 拒投 `PREVOTE`） |
| `body_hash` | `Hash32` | 不可变块体承诺 **`SHA256(CanonicalCBOR(BlockBody))`**（将 `~420 B` 块头与最高 `4 MiB` 交易/更新体密码学解耦！） |
| `proposer_bls_reveal` | `SeedReveal` | `orig_proposer_id` 对 `LMR_BLS_SEED_V1(block_height, prev_block_seed)` 的带算法标签唯一随机揭示（V1 `seed_alg_id = 1 [BLS12-381]`，可经未来 LIP 升级为后量子 VRF） |
| `roster_merkle_root` | `Hash32` | 结算后花名册、退网队列、永久吊销集、LIP 治理状态与双签防重集 Merkle 根（已移除 `0x05` 分段日历） |
| `stubs_merkle_root` | `Hash32` | 活跃 Stub 记录（`0x11`）、模块/声明名锁（`0x12/0x13`）、DA 首次达标高（`0x14`）与收费拒单防重索引（`0x15`）Merkle 根 |
| `goals_state_merkle_root` | `Hash32` | 全部 `GoalRecord`、拆题路线、活跃承诺、待决案件与活跃未付方案（已付/撤销必删 `0x25` 叶，由闭合状态 + 无 `0x25` 唯一表达已付）Merkle 根 |
| `gas_state_merkle_root` | `Hash32` | 钱包余额与单一全账户 `u64` 滑窗、节点独立底仓/未成熟收益队列、发行/销毁统计与费率状态 Merkle 根 |
| `next_block_seed` | `Hash32` | 块头派生缓存：`SHA256(CanonicalCBOR(["LMR_NEXT_SEED_V1", prev_block_seed, proposer_bls_reveal]))`（验证者强制重算比对） |
| `next_base_rate` | `Lemma` | 块头派生缓存：下一块计算单价（验证者强制按 §6.1 精确重算比对） |
| `next_ema_base_rate` | `Lemma` | 块头派生缓存：下一块生效的单边向上防爆棘轮基准 `ema_base_rate`（仅在 `Epoch` 末尾块按 `α = 1/8` 更新，其余块与上块一致；支撑检查点同步离线直读 `ema_base_rate[tx.block_ref]`） |
| `next_transfer_fee_lemma` | `Lemma` | 块头派生缓存：下一块纯转账单价（验证者强制按 §6.1 精确重算比对） |

#### 不可变块体 `BlockBody`（9 字段 · 硬顶 `≤ 4,177,408 B` [`4 MiB - 16 KiB - 512 B`] · 100% 离线确定性可重放）
| 字段 | 类型 | 硬约束 / 说明 |
| :--- | :--- | :--- |
| `filed_disputes` | `Vec<TxHeader>` | 本块立案的 `0x02 PROOF_CHALLENGE` 已签轻头列表（硬顶 **`≤ 64` 笔/块**，不占 `ledger_txs` 配额也不计入 `U_tr`；直接按 `0x24` 导出唯一 `case_id` 并即刻写入受波及未付目标的 `blocking_case_ids` 截停放款，零冗余封装体！） |
| `resolved_disputes` | `Vec<ReviewCert>` | 本块达成 `≥ params.review_quorum`（V1 `≥ 4/5`）的复审终裁证书（`0x56`，硬顶 **`≤ 64` 笔/块**，须匹配当前 `panel_epoch`），确定性触发罚没、撤销、DAG 级联 `taint_reasons`、保池/重开或解冻 |
| `double_sign_slashes` | `Vec<DoubleSignSlash>` | 本块实锤见证人双签铁证（`0x66 DOUBLE_SIGN_REPORT`，硬顶 **`≤ 64` 笔/块**）：`[witness_id, block_height, round, step (1=PREVOTE|2=PRECOMMIT), vote_a, vote_b, whistleblower_node_id, whistleblower_sig]`（校验规范排序与 `LMR_WHISTLEBLOWER_V1` 签名防抢赏，离线节点直接验双签并由 `Roster[h-1]` 或 `0x02` 导出 50% 举报赏金去向，解决 D05） |
| `ledger_txs` | `Vec<TxHeader>` | 本块分区有序的直通账本交易：**前段为常规直通（`0x10 QED_TRANSFER / 0x11 NODE_BOND / 0x21 GOAL_SPONSOR / 0xF0 DEVNET_AIRDROP`，于阶段 3 执行，其中 `0x11` 新入册硬顶 `≤ 16 笔/块`），后段为新增 `0x23 GOAL_COMMIT`（于阶段 5b、目标结题与放款完成后顺序执行，严禁在任一 `0x23` 后出现非 `0x23` 交易！）**；`PROOF_CHALLENGE` 已进 `filed_disputes`；整张 `ledger_txs` 计数硬顶 **`2,048 笔/块`** 且与整个 `BlockBody` 共享 **`≤ 4,177,408 B` (`4 MiB - 16 KiB - 512 B`)** 字节硬顶；通道 B 调价等效负载 **`U_tr_eff = max(U_tr_count, ceil(ledger_txs_paid_cbor_bytes / 2_048))`** 严格统计本列表内全部收费直通交易 [`QED_TRANSFER + NODE_BOND + GOAL_SPONSOR + GOAL_COMMIT`] 的笔数与规范 CBOR 字节总和，不含免费 `0xF0` 与阶段 2 争议；**100% 合法执行成功，透支或失效 `GOAL_COMMIT` / `NODE_BOND` 由提议人构块前剔除** |
| `executed_tx_refs` | `Vec<[Hash32, Hash32]>` | 本块按显式执行拓扑序排列的编译类交易引用 `[tx_cid, cert_hash]`（**统一覆盖 `COMMITTEE_CONFIRM` 与 `COMMITTEE_REJECT`**，硬顶 **`≤ 512` 笔/块** 防冷补拉超时 [H05]；缺失任意记录的节点均用 `0x70 WANT_TX_RECORD` 精确补拉！） |
| `da_confirmed_txs` | `Vec<Hash32>` | 本块首次收齐 `≥ min(params.da_required_copies, (active_archives[h-1] \ slashed_phase2).len())` 份不同 `archive_node_id` 合法 `0x78 DA_RECEIPT` 的升序去重 `tx_cid` 列表（于阶段 4 执行 `executed_tx_refs` 之后写入 `0x14 \|\| tx_cid -> [h]`，支持同块 PASS 当块达标，已达标者严禁重复写入，解决 `B05 / B08 / C12 / N04 / A2`） |
| `node_updates` | `Vec<NodeHeartbeatUpdate>` | 本块续租与属性更新（5 槽）：`[node_id, is_archive, supported_foundations, supported_features, seal_commitment_opt]`（按 `node_id` 严格升序去重，同节点多份合法心跳仅取最高有效一份，同高退网优先于心跳，禁止包含同块 `0x11` 新入册节点） |
| `dropped_nodes` | `Vec<[NodeId, u8]>` | 本块**拟退册请求**列表（硬顶 **`≤ 2,048` 条/块**，按 `node_id` 严格升序去重）：`reason: 1 = GRACEFUL_LEAVE`（对应 `0x31 NODE_LEAVE` 空载荷控制包） / `2 = LEASE_EXPIRED`（租约过期移除）；实际移出或置 `leave_deferred = true` 由阶段 6 确定性裁定（解决 `C11`） |
| `passed_archive_nodes` | `Vec<NodeId>` | 仅每审计周期块（`block_height % params.archive_audit_interval_blocks == 0`，解决 `C12`）填入**基于块前视图 `Roster[h-1] \ slashed_phase2` 算出的当轮受检切片**内通过 `ARCHIVE_AUDIT` 的升序归档节点列表（非审计块恒为 `[]`；当 `ArchivableList[h-1]` 为空时必须等于整个当轮受检切片） |

---

## 5. 创世、供应链与客户端引导文件规范

### 5.1 `genesis.json`（7 字段永久创世基因，全量决定 `genesis_hash = SHA256(CanonicalCBOR(genesis))`）
> **严格三层隔离原则**：
> 1. **永久创世事实（进 `genesis.json`）**：仅保留 7 个不可变 `Block #0` 创世基因字段；生产网 **`genesis_seeds.len() >= 4`**（`4-of-4 GENESIS_READY` 同步点火，`W = 4, Q = 3` 自 `Block #1` 即成立真 BFT `f = 1`）；
> 2. **可随 LIP 演进的协议常量（写进 Rust 代码 `ProtocolParams::MAINNET_V1`）**：由客户端按纯函数 `ProtocolParams::for_block(genesis, block_height, active_features)` 解析（`blocks_per_epoch` 创世后永久不可变，直接 `epoch(h) = h / params.blocks_per_epoch`，彻底移除 `0x05` 分段日历）；
> 3. **Devnet 专属加速覆写（`devnet_overrides`，主网与 Testnet 物理禁用）**：仅 `network == 3 (DEVNET)` 允许在顶层存在该字段；**`MAINNET` 与 `TESTNET` 创世解码器只接受该键缺席（出现空对象或 `null` 亦直接拒载）**。

#### 主网 / Testnet 创世 `genesis.json`（仅 7 字段；Testnet 仅将 `network` 设为 `2`）
```json
{
  "version": 1,
  "network": 1,
  "genesis_seed": "sha256:...",
  "initial_foundation": "mathlib-v4.36.0",
  "mathlib_manifest_sha256": "sha256:...",
  "genesis_seeds": [
    {
      "auth_pubkey": [2, "mldsa44_pk_hex_seed1..."],
      "seed_pubkey": [1, "bls12381_pk_hex_seed1..."],
      "reward_wallet": "wallet_id_hash32_hex_w1...",
      "is_archive": true
    },
    {
      "auth_pubkey": [2, "mldsa44_pk_hex_seed2..."],
      "seed_pubkey": [1, "bls12381_pk_hex_seed2..."],
      "reward_wallet": "wallet_id_hash32_hex_w2...",
      "is_archive": true
    },
    {
      "auth_pubkey": [2, "mldsa44_pk_hex_seed3..."],
      "seed_pubkey": [1, "bls12381_pk_hex_seed3..."],
      "reward_wallet": "wallet_id_hash32_hex_w3...",
      "is_archive": true
    },
    {
      "auth_pubkey": [2, "mldsa44_pk_hex_seed4..."],
      "seed_pubkey": [1, "bls12381_pk_hex_seed4..."],
      "reward_wallet": "wallet_id_hash32_hex_w4...",
      "is_archive": true
    }
  ],
  "genesis_goals_merkle_root": "sha256:..."
}
```
*(注：创世投影、题池与初始状态 `State[0]` 逐字节精确规则 [解决 `B09 / D12 / C02` · 方案 A2 零 IP 上链 + `rc11` 后量子敏捷]：*
- ***创世 CBOR 投影与真 BFT 席位硬校验**：生产网（`network ∈ {1, 2}`）固定为 7 元 CBOR Tuple `[version, network, genesis_seed, initial_foundation, mathlib_manifest_sha256, genesis_seeds, genesis_goals_merkle_root]`（整包 `≤ 128 KiB`）；每项种子为 4 元 Tuple `[auth_pubkey: AuthPubKey, seed_pubkey: SeedPubKey, reward_wallet: WalletId, is_archive: bool]`（官方创世默认 `auth_pubkey.alg_id = 2 [ML-DSA-44]`，派生 `node_id = derive_node_id(auth_pubkey)`），`genesis_seeds` 须按派生 `node_id` 原始字节**严格升序**、`node_id` 与 `seed_pubkey` 全表唯一，且生产网必须满足 **`genesis_seeds.len() ≥ 4`**（`5` 台以上由全体 `genesis_seeds` `100%` 互签 `0x60 GENESIS_READY` 点火，首块按 §6.2 取 `W = min(5, genesis_seeds.len())`）。`DEVNET (3)` 无覆写时同为 7 元 Tuple，带覆写时为 8 元 Tuple `[..., devnet_overrides_tuple]`——`devnet_overrides_tuple` 为固定 11 槽有序数组 `[allow_single_node_bootstrap, block_duration_sec, blocks_per_epoch, lease_expiry_blocks, medium_goal_delay_blocks, flagship_delay_blocks, goal_commit_window_blocks, feature_lockin_threshold_bps, feature_grace_epochs, earned_bond_floor_lemma, max_tx_cu]`（每项为 `Option<T>`，全 `null` 视作非法覆写须省略第 8 槽；强制校验 `block_duration_sec ≥ 1`、**`1 ≤ blocks_per_epoch ≤ 100_000_000`**（保 `epoch_rate_sum` 永不溢出 `u64`）、`lease_expiry_blocks ≥ 1`、**`goal_commit_window_blocks ≥ 1`、`36 × goal_commit_window_blocks ≤ 100_000` 且 `u128(commit_base_deposit_lemma) + 35 × u128(goal_commit_window_blocks) × u128(commit_per_block_deposit_lemma) ≤ u128(u64::MAX)`**、`max_tx_cu ≥ 1`、`feature_lockin_threshold_bps ∈ 1..=10_000`，解决 `C15 / B07`）；生产解码器见 8 元 Tuple 或 JSON 中任何 `devnet_overrides` 键直接拒载。*
- ***伴随创世题池 `genesis-goals.cbor.zst`**：单帧 Zstd（压缩 `≤ 1 MiB` / 解压 `≤ 16 MiB`），解压后为 CBOR 数组 `Vec<GenesisGoalEntry>`，每项为 `[goal_id: String, title: String, foundation: String, deps_lock: BTreeMap<String, Hash32>, escrow_lemma: Lemma (≥ 1 QED), statement_raw_bytes: Bytes (1..=32_768 B)]`，须按 `goal_id` UTF-8 原始字节**严格升序去重**；`genesis_goals_merkle_root` 为 §0.5 Merkle 树对 `(goal_id_utf8, CanonicalCBOR(entry))` 的根哈希（空题池合法，其根为 `SHA256("LMR_EMPTY_TREE_V1")`）；导入 `State[0]` 时每项初始化目标树完整 11 元叶 `0x21 || goal_id_utf8 -> [null, foundation, SHA256(statement_raw_bytes), deps_lock, 1, 0, escrow_lemma, null, null, [], []]`。*
- ***`State[0]` 精确初值**：`block_seed[0] = genesis.genesis_seed`，`timestamp[0] = 0`；所有 `genesis_seeds` 初始写入完整 **10 元叶** `0x01 || node_id -> [auth_pubkey, seed_pubkey, reward_wallet, is_archive, 0, params.lease_expiry_blocks, "lean-cpp-4.36.0", [initial_foundation], [], false]`；**`0x04` 创世初始为空**（实行全网盲计票，仅在 LIP 达标 `LOCKED_IN` 时建叶，零 `SIGNALING / EXPIRED` 状态树分裂隐患；已彻底移除 `0x05` 分段日历叶）；`stubs_merkle_root` 初值为空树根 **`SHA256("LMR_EMPTY_TREE_V1")`**；经济单例 `0x30` 初始 10 元组 **`[1_000_000, 1_000_000, 0, 0, 10_000, ∑_{g ∈ genesis_goals} g.escrow_lemma, 0, 0, 0, active_archives_sorted]`**（依次为 `base_rate, ema_base_rate, epoch_rate_sum, epoch_rate_blocks, transfer_mult_bps, total_supply, total_minted, total_burned, audit_cursor, active_archives_sorted`；`MIN_BASE_RATE = 1_000_000` [`0.001 QED/CU`]、`MAX_BASE_RATE = 100_000_000_000` [`100 QED/CU`]，创世预锁赏金池属初始锁定供给不计入增发，`active_archives_sorted = [derive_node_id(s.auth_pubkey) for s in genesis_seeds if s.is_archive]` 升序）；`genesis_state_hash = SHA256(CanonicalCBOR(["LMR_GENESIS_STATE_V1", genesis_hash, roster_root_0, stubs_root_0, goals_root_0, gas_root_0]))` 作为 `Block #0` 摘要及 `Block #1.prev_block_hash`。)*

#### 客户端代码内置协议参数表（`ProtocolParams::MAINNET_V1` · 随 LIP Epoch Feature Gate 演化）
| 参数 | Mainnet / Testnet V1 默认值 | Devnet 默认 / 可在 `devnet_overrides` 覆写 | 说明 |
| :--- | :--- | :--- | :--- |
| `allow_single_node_bootstrap` | `false`（硬编码锁死） | 可覆写 `true/false` | 仅 Devnet 允许 `N = 1 → 2 → 3 → 4+` 渐进扩容 |
| `min_genesis_nodes` | `4`（硬编码锁死） | `1`（开启单机）或 `4` | 生产创世 4 节点点火（`W = 4, Q = 3`，真 `f = 1` BFT） |
| `steady_witness_count` | `5`（`Q = 4`，未来 LIP 可升至 `7/5`、`10/7`） | 沿用 `5`（`Q = 4`） | `N ≥ 5` 稳态 5 席见证人、严格 4 票终局（真 `f = 1` BFT；大网阶段可通过 LIP 平滑升至 `f = 2/3`） |
| `committee_size_m` | `3`（扩池 `3 → 5 → 7`，未来 LIP 可升至 `5`） | 沿用 `3` | 快路径委员会基础冗余度（V1 轻起步将算力浪费从 `5×` 压至 `2~3×`，网络壮大后通过 LIP 平滑升至 `5 → 7 → 9`） |
| `committee_quorum_k` | `2`（防单点作恶数学下界，未来 LIP 可升至 `3`） | 沿用 `2` | 快路径委员会最小达成票数（V1 死守 `k ≥ 2` 防单点造假/敲诈驳回） |
| `review_panel_size` | **`5`**（真 BFT `f = 1`，与 `W = 5, Q = 4` 对齐；未来大网 LIP 可升至 `7`） | 沿用 `5` | 独立复审庭规模与旗舰（`≥ 10,000 QED`）放款外审池门禁（中档 `[100, 10k) QED` 豁免外审人数硬锁，彻底消除创世 4~9 节点锁款死锁） |
| `review_quorum` | **`4`**（V1 `≥ 4/5`，未来随 `review_panel_size = 7` 同步升 `5`） | 沿用 `4` | `0x56 REVIEW_CERT` 最小有效复审签名数 |
| `nominal_lanes_per_node` | `2` | 沿用 `2` | 单节点名义并发核验 Lane 数（用于 EIP-1559 通道 A 扣除 `committee_size_m` 冗余倍数后的真实有效产能换算） |
| `block_duration_sec` | `60` | 默认沿用 `60`（仅测速场景可创世覆写） | 出块目标周期 |
| `tx_inclusion_window_blocks` | `15`（15m） | 沿用 `15` | 全链交易统一确定性收录窗口 `[H + 1, H + 15]`（兜住 5m 大原子题 + 2.04× 压线机 + 扩池；本地排队 TTL 为纯本地调度，不进签名头） |
| `blocks_per_epoch` | **`1_440`（创世后永久不可变 · 精确 1 天，禁止 LIP 修改；Testnet 与 Mainnet 完全一致）** | Devnet 默认 **`60`（1 小时）**，可创世覆写一次，运行期不可变 | 统一 Epoch 刻度（直接 `epoch(h) = h / blocks_per_epoch`，删除 `0x05` 分段日历；管辖 1 Epoch 预热龄、退网解锁 `1 Epoch`、归档冷切与 LIP 统票） |
| `lease_expiry_blocks` | `30`（30m） | 可覆写（如 `5`） | 节点轻活跃租约窗口 |
| `medium_goal_delay_blocks` | `10`（10m） | 可覆写（如 `2`） | **`[instant_threshold, 10_000) QED`** 中档赏金冷静锁仓期，其中 **`instant_threshold = min(100 QED, params.earned_bond_floor_lemma)`**（`25 QED` 创世起步期为 **`25 QED`**，确保 `k = 2` 串谋最小罚没 `50 QED` 恒为最大秒放金额的 **`≥ 2×`**，彻底封死 `[50, 100) QED` 盈利套利；未来 LIP 将底仓调高至 `50 / 100 QED` 时秒放门槛同步自动抬升至 `50 / 100 QED`！） |
| `flagship_delay_blocks` | `60`（1h） | 可覆写（如 `3`） | `≥ 10_000 QED` 旗舰赏金冷静锁仓期 |
| `goal_commit_window_blocks` | `10`（10m，最小承诺窗） | 可覆写（如 `3`） | 可选 `GOAL_COMMIT` 灵活连续窗口下限（最大窗 `max_commit_window_blocks = 36 × goal_commit_window_blocks` [主网 `360` 块 / 6h]） |
| `commit_base_deposit_lemma` | `10_000_000_000`（`10 QED`） | 沿用 `10 QED` | 最小承诺窗静态保底押金（与 `ema_base_rate` 棘轮底线及无上限比例曲线 A 取最大；Track 2 LIP 可调） |
| `commit_per_block_deposit_lemma` | `400_000_000`（`0.4 QED/块`） | 沿用 `0.4 QED/块` | 超出最小窗后每延长 1 块的静态递增保底押金（常态底线 `10..=150 QED`；Track 2 LIP 可调） |
| `commit_base_ppm` | `500`（`0.05%`） | 沿用 `500` | 无上限 `S[h-1].escrow` 比例承诺押金曲线 A 起始百万分比（`W = min_W` 时 `0.05%`；Track 2 LIP 可调） |
| `commit_per_block_ppm` | `10`（`0.001%/块`） | 沿用 `10` | 曲线 A 每延长 1 块递增百万分比（`W = 60 → 0.10%`、`180 → 0.22%`、`360 → 0.40%`，硬封顶 `1_000_000`；Track 2 LIP 可调） |
| `challenge_min_bond_lemma` | `10_000_000_000`（`10 QED`） | 沿用 `10 QED` | `0x02 PROOF_CHALLENGE` 静态挑战押金保底（Track 2 LIP 可调） |
| `challenge_cu_multiplier` | `14`（预留 `5 → 7` 复审满额算力余量） | 沿用 `14` | `0x02` 按被挑战算力与 `ema_base_rate` 单边向上棘轮乘数（`max(10 QED, 14 × target_cu × ema)`，V1 5 人复审 `50%` 均分盈余覆盖 `1.4×` 算力，未来 LIP 升至 7 人仍恰好覆盖 `1.0×` 无需改参） |
| `storage_min_rate_per_kib_lemma` | `500_000`（`0.0005 QED/KiB`） | 沿用 `500_000` | 按字节存储费静态保底单价（与 `floor(ema_base_rate / 2)` 取最大；Track 2 LIP 可调） |
| `transfer_base_fee_lemma` | `2_000_000`（`0.002 QED/笔`） | 沿用 `2_000_000` | 通道 B 直通账本基础底价（50% 销毁 + 50% 原打包人；拥堵倍率 `1×..1,000×` = `0.002..2.0 QED`） |
| `feature_lockin_threshold_bps` | **`8_000`（`80%`，精准对齐稳态 BFT 法定票 `Q / W = 4 / 5`）** | 可覆写 | Epoch 边界满 `1 Epoch`（24h）预热节点盲计票无私钥自动 `LOCKED_IN` 阈值 |
| `feature_grace_epochs` | `3`（3 天） | 可覆写（如 `1`） | LIP 锁存后宽限周期（到期 Epoch 第 1 块全网齐步 `ACTIVE`） |
| `earned_bond_floor_lemma` | **`25_000_000_000`（创世轻起步 `25 QED`，亦即生产 LIP 硬底线 `≥ 25 QED`，未来随生态成熟经 Track 2 LIP 平滑上调至 `50 / 100 QED`）** | 创世可覆写至 `≥ 0`（例 `0` 或 `5 QED`；仅 Devnet 豁免 `25 QED` 底线，解决 `B05`） | 单节点可退还经济质押底仓（方案 A2 核心抗女巫锚点：非创世新节点须经 `0x11 NODE_BOND` 一次性锁足此额方可入册，早期志愿种子节点可由官方定向补贴 `25 QED` 底仓、研究者解 1 道入门题即可自并网；创世 4 种子 0 预挖点火、前 **`200` 块（~3h20m）** 通过 `50%` 劳动分流攒满 `25 QED`；未来 Track 2 LIP 平滑上调时不踢老节点仅恢复 50% 分流/允许 `0x11` 补仓，下调时在激活块阶段 1 将超额 `B - final_cap` 划入 `0x33` 经锁期平滑退还） |
| `earned_bond_ratio_bps` | `5_000`（`50%` 渐进分流，LIP 可调 `1_000..=10_000`） | 沿用 `5_000` | 底仓未满时（创世 4 种子冷启动期或 LIP 上调底仓后）单笔劳动收益补入 `0x32` 的比例（`to_bond = min(cap.saturating_sub(B), floor(R × ratio / 10_000))`，奇数余数 `1 lemma` 归 `0x33`） |
| `reward_bucket_blocks` | `60`（`1h` 桶宽，LIP 约束 **`1 ≤ W ≤ blocks_per_epoch`**） | Devnet `blocks_per_epoch < 60` 时默认 `1`，否则 `60` | `0x33` 未成熟收益成熟高度向上对齐的桶宽（`mature_blk = ceil((h + D) / W_eff) × W_eff`，`W_eff = min(W, blocks_per_epoch)` 仅适配 Devnet 极短周期覆写；延迟范围为 `D .. D + W_eff - 1` 块，阶段 5 解冻释放不受桶边界延迟） |
| `max_tx_cu` | **`300`**（`6.0M maxHB` ≈ 参考机 5m） | 可覆写 | 单笔交易声明 CU 统一天花板（零双档复杂度；动态墙钟由下方 `wall_clock_*` 参数导出） |
| `wall_clock_min_sec` / `wall_clock_base_ms_per_cu` / `wall_clock_slack_bps` | **`120`** / **`2_041`** / **`2_000`（`+20%` 冗余，Track 2 LIP 可调 `500 ..= 10_000` 即 `5%..=100%`）** | 沿用 | 动态墙钟硬熔断纯整数公式：`max(wall_clock_min_sec, ceil(cu_declared × wall_clock_base_ms_per_cu × (10_000 + wall_clock_slack_bps) / 10_000_000))`——其中 `2_041 ms/CU` 锚定最慢合规机准入上限 **`≤ 8.0 s`**（`8.0 / 3.92 ≈ 2.04×`；实测覆盖 EPYC Milan `~6.6 s`，后续待 validator 上线采集社区 Lean 遥测校准），创世 `+20%` 冗余导出 V1 精确 **`2.4492 s/CU`**（`1/48 CU → 120s`, `60 → 147s`, `180 → 441s`, `300 → 735s`）；无 zram/swap 气囊，撞线 `SIGKILL` |
| `archive_audit_interval_blocks` | `5`（5m） | 沿用 `5` | 归档分片与 Sector PoRep 抽检周期 |
| `seal_sector_chunks` | **`8_192`**（`8_192 × 4 KiB = 32 MiB` = `1_048_576` 个 `32 B` DRG 节点；**创世不可变**） | 可覆写（如 `4` = `16 KiB` 供 Devnet/SimNet 秒级压测） | **`rc17` 归档专属封存固定 Sector 尺寸**（按 `ArchivableList` 累积 `4 KiB` 分片槽位定长切分；禁止 LIP 热改以保旧 Sector 边界永不漂移） |
| `seal_sloth_rounds` | **`20`**（单核整 Sector 封存 `~150 s > 60 s`；解码 `~0.43 s`；单页验真 `~3 µs`；**创世不可变**） | 可覆写（如 `4`） | **`rc17` Sloth-256（`p = 2^256 - 189`）每 `32 B` 节点顺序开平方轮数**（与 `seal_sector_chunks` 一并锁死为创世不可变，避免热改导致历史旧 Sector `0x76` 验真失效；未来升级须引入带版本号的新 Seal 算法） |
| `seal_grace_blocks` | **`10`**（`10 min`；**Track 2 LIP 可调**） | 默认沿用 `10`（与 Mainnet 对齐） | **`rc17` 新 Sector 凑满后的封存上链宽限块数**（`S_required(h) = S_complete(h - 1 - seal_grace_blocks)`） |
| `heartbeats_raw_per_cu` | `20_000_000` | 沿用 `20_000_000` | Lean 原始总心跳计费换算（`20k maxHB = 20M raw`） |
| `max_lane_rss_mib` | `6_144`（`6 GiB`） | 沿用 `6_144` | 单沙盒 Lane `cgroup v2` 内存硬顶（适配 `8 GiB` 云服务器单通道串行；未来可经 Track 2 LIP 调整） |
| `max_top_level_decls` | `128` | 沿用 `128` | 单文件静态门禁顶层声明上限（与 `CommitteeOutcome ≤ 32 KiB` / `0x53 ≤ 64 KiB` 纯 2 次幂预算闭环，解决 B06） |
| `export_profile` | **`0` (`PROP_ONLY` 主网保底：单笔允许 `1..=128` 条公开 `: Prop` `theorem`/`lemma`；若充分压测无致命缺陷可通过 Track 2 LIP 升级至 `1`)** | 默认沿用 **`0` (`PROP_ONLY`，与 Mainnet 对齐)** | `SPEC-02 §5.0` 验证器双档导出轮廓：`0 = PROP_ONLY` 仅允许公开 `: Prop` 定理/引理（内部 `private` 辅助与策略不限），`1 = SLIM_ROUTE_C` 放开公开纯 term `def`/`structure`/`class`/`instance`/`notation`；`0` 为 `1` 严格子集，`0 → 1` 100% 向前兼容 |
| `enabled_sig_algs` | `[1, 2]`（`1 = Ed25519` 可选兼容、`2 = ML-DSA-44` 官方默认；Track 2 LIP 可扩 `3+` 或落日移除 `1`） | 沿用 `[1, 2]` | 允许通过共识验签的签名算法白名单（绝不锁死创世） |
| `enabled_seed_algs` | `[1]`（V1 `1 = BLS12-381`；Track 2 LIP 可扩 `2 = 后量子 VRF`） | 沿用 `[1]` | 允许用于 `proposer_bls_reveal` 的唯一随机揭示算法白名单 |
| `max_block_finalized_bytes` | `4_194_304`（`4 MiB`；**未来 LIP 升至 `W = 7/10` 须同步扩至 `4 MiB + 32 KiB` / `5 MiB`**） | 沿用 `4 MiB` | 链上完整终局块 `Block = [BlockHeader, BlockBody, FinalityCert]` 编码硬顶（用于 `0x74/0x75` 与归档；V1 `W = 5` 最坏 `4,190,173 B < 4 MiB`；`W = 7` 为 `4,195,093 B`、`W = 10` 为 `4,202,473 B`，升档须联动调整） |
| `max_block_announce_gossip_bytes` | **`32_768`（`32 KiB`；`TopicId_blk` 硬顶，天然兼容内嵌 `BlockHeader`、`≤ 2 KiB` 内联小块体及未来 `W = 7/10`）** | 沿用 `32 KiB` | `0x82 BLOCK_FINALIZED_ANNOUNCE` 实时 Gossip 轻公告帧顶（`W = 5` `ML-DSA-44` 含 `BlockHeader` + `20` 片哈希实测 `15,913 B`，小块体 `2 KiB` 内联 `17,315 B`，`W = 10` 内联 `29,615 B < 32 KiB`，`iroh-gossip` 队列恒定 `1 MiB/peer`） |
| `max_block_header_bytes` / `max_block_body_bytes` | **`512`** / **`4_177_408`**（`4 MiB - 16 KiB - 512 B`；Track 2 LIP 随 `SeedReveal` 演进与 `W` 联动可调） | 沿用 | 不可变定长 `BlockHeader`（V1 `BLS12-381` 最坏 `457 B`，常态 `433 B`）与变长 `BlockBody`（满载 `16` 片精确 `261,088 B/片` 零填充）字节硬顶 |
| `max_propose_frame_bytes` | `8_388_608`（`8 MiB`；Track 2 LIP 可调） | 沿用 `8 MiB` | `0x61 BLOCK_PROPOSE`（含 `evidence` 与 `locked_qc`）与 `0x70..0x75` 同步响应帧顶 |
| `repropose_reserve_bytes` | `16_384`（`16 KiB`；V1 `W = 5` `ML-DSA-44` 实测 `12,344 B`，**LIP 升 `W = 7/10` 时同步调至 `32 KiB`**） | 沿用 `16 KiB` | `D04` `0x61` 首提（`r = 0`）强制预留的换轮重提安全余量 |
| `max_tx_header_bytes` / `max_tx_envelope_bytes` | `16_384`（`16 KiB`） / `131_072`（`128 KiB`；Track 2 LIP 可调） | 沿用 | 单笔签名轻头与附件投递包字节硬顶（配套 `max_deps_lock_items = 128`、`max_deps_lock_bytes = 8_192`） |
| `max_confirm_frame_bytes` / `max_reject_frame_bytes` / `max_review_cert_bytes` | `262_144`（`256 KiB`） / `65_536`（`64 KiB`） / `32_768`（`32 KiB`；Track 2 LIP 随 `m/W` 与新签名算法联动可调） | 沿用 | `0x80 / 0x81 / 0x56` 证书帧顶 |
| `max_executed_txs_per_block` | `512`（Track 2 LIP 可调） | 沿用 `512` | 单块 `executed_tx_refs` 编译类交易计数硬顶 |
| `max_ledger_txs_per_block` / `transfer_target_per_block` | `2_048` / `1_024`（Track 2 LIP 可调） | 沿用 | 通道 B 单块直通账本计数硬顶与 EIP-1559 调价目标笔数 |
| `max_joins_per_block` / `max_node_updates_per_block` / `max_archive_audits_per_block` / `max_da_receipts_per_block` / `max_disputes_per_block` | `16` / `512` / **`256`** / `512` / `64`（单类上限、构块边编码动态预留字节；Track 2 LIP 可调） | 沿用 | 单块新入册、心跳续租、归档抽检（阶段 6a 唯一切片上限，千台级可 LIP 调高至 `512`）、DA 签收与争议配额 |
| `da_required_copies` | `2`（实际门槛 `min(da_required_copies, M_arch)`；大网经 Track 2 LIP 可升至 `3 / 5`） | 沿用 `2` | 单笔交易写入 `da_confirmed_txs` 所需的独立在册归档签收副本数 |
| `archive_da_stipend_lemma` | `1_000_000_000`（`1.0 QED/块`；Track 2 LIP 可调） | 沿用 `1 QED` | 每块向当块中签归档集合（`≤ K` 台时全员均分）发放的永久归档 DA 津贴 |
| `archive_da_reward_sample_k` | **`16`**（Track 2 LIP 可调 **`1 ..= 1_024`**，硬底线 `≥ 1`） | 沿用 `16` | **方案 C · 归档 DA 块奖封顶 VRF 抽样数 `K`**：`final_active_archives.len() ≤ K` 时自动全员均分（冷启动零方差），`> K` 时每块用 `next_block_seed[h]` VRF 抽 `K` 台均分，永久封死每块 `O(K)` 状态树写上界；社区可随体感经 LIP 平滑调高 `K`（如 `32/64/128`）降低方差或下调 `K` |
| `panel_timeout_blocks` | `30`（30m；若 Track 2 LIP 修改 `block_duration_sec` 须同步联动调整） | 沿用 `30` | 独立复审庭 `IN_REVIEW` 超时递增 `panel_epoch` 重抽周期 |

> *(注：纯本地 P2P 与运维配置——如 `bootstrap.toml` 种子列表、最大连接数 `64`、单对端流 `8`、Lane 0/1/2 背压占比、BFT 本地 `8s` 换轮超时、单流读写超时 `2s/5s/8s`、时钟前瞻护栏 `+120s` 与本地 `≤ 8.0s` 准入自检——均属于 `node.toml` / Track 0 客户端配置，**绝不写入创世，也无需走链上 LIP**。)*

### 5.2 `mathlib-manifest.json`（3-of-5 独立构建者硬件多签，确定性容器交叉编译）
> `mathlib_manifest_sha256` 严格锚定**剥离 `builder_sigs` 后的规范正文**（确保 3、4 或 5 份多签均产生唯一清单哈希）；所有独立构建者在相同官方固定 Linux 容器环境确定性构建，`targets` 映射按 `target_triple` 独立锚定各自全部运行时文件（含 `.olean` 与辅助产物，解决 H15）。

```json
{
  "version": 1,
  "foundation": "mathlib-v4.36.0",
  "compatible_from": ["mathlib-v4.36.0"],
  "lean_toolchain": "leanprover/lean4:v4.36.0",
  "mathlib_git_commit": "sha1:...",
  "activate_at_epoch": 0,
  "targets": {
    "x86_64-unknown-linux-gnu": {
      "loader_mode": "setup_json_v436",
      "files_merkle_root": "sha256:...",
      "files": [
        { "path": "Mathlib/Data/Nat/Prime/Defs.olean", "size": 41280, "sha256": "..." }
      ]
    }
  },
  "builder_sigs": [
    { "builder_id": "wallet_id_hash32_hex_b1...", "sig": [2, "mldsa44_sig_hex_b1..."] },
    { "builder_id": "wallet_id_hash32_hex_b2...", "sig": [2, "mldsa44_sig_hex_b2..."] },
    { "builder_id": "wallet_id_hash32_hex_b3...", "sig": [2, "mldsa44_sig_hex_b3..."] }
  ]
}
```

### 5.3 Validator 发版内置引导表（`bootstrap.toml` · 不进 `genesis_hash`，支持本地覆盖）
```toml
iroh_relays = [
  "https://relay1.lemmarium.org",
  "https://relay2.lemmarium.org",
  "https://relay3.lemmarium.org",
]
allow_public_iroh_relays = true   # 仅作打洞信令兜底；严禁纯中继入册/长期运行

bootstrap_peers = [
  # endpoint_id 为 iroh QUIC 传输层 Ed25519 EndpointId；node_id 为默认 ML-DSA-44 派生的 32 B 共识 NodeId（经 0x40 PEER_HELLO 密码学绑定）
  { endpoint_id = "iroh_endpoint_seed1...", node_id = "mldsa44_node_id_hex_seed1...", direct_addrs = ["198.51.100.1:4001"] },
  { endpoint_id = "iroh_endpoint_seed2...", node_id = "mldsa44_node_id_hex_seed2...", direct_addrs = ["203.0.113.2:4001"] },
  { endpoint_id = "iroh_endpoint_seed3...", node_id = "mldsa44_node_id_hex_seed3...", direct_addrs = ["192.0.2.3:4001"] },
  { endpoint_id = "iroh_endpoint_seed4...", node_id = "mldsa44_node_id_hex_seed4...", direct_addrs = ["[2001:db8:0:1::4]:4001"] },
]
mathlib_mirrors = [
  "https://r2.lemmarium.org/mathlib/",
  "https://github.com/lemmarium/mathlib-stripped/releases/download/",
]
default_rpc_urls = [
  "https://rpc1.lemmarium.org",
  "https://rpc2.lemmarium.org",
]
```

---

## 6. 确定性块状态机规范（单一事实源 · 解决 B01–B11 & P0-06/08 & A01–A07）

> **唯一节点劳动收益入账子程序 `credit_node_reward(node_id, origin_reward_wallet, R, h)`（全协议唯一入口 · 解决 `A01 / M03` 方案 A）**：
> 阶段 2 复审赏、阶段 4 **逐笔**验题与打包分成、阶段 7 归档奖**每一笔独立收益事件**（严禁跨交易先整块汇总再取整！）统一调用本子程序；若 `R == 0` 直接空操作（绝不建零额叶），否则严格按三支顺序互斥执行：
> 1. **吊销或暂缓离册**：若 `node_id ∈ 0x03` 或 (`node_id ∈ 0x01` 且 `0x01[node_id].leave_deferred == true`)，则 `R` **100% 永久销毁**（计入 `burned[h]`）；
> 2. **正常在册**（`node_id ∈ 0x01` 且 `!leave_deferred`）：记 `B = 0x32.get(node_id).unwrap_or(0)`、`cap = params.earned_bond_floor_lemma`、`W_eff = min(params.reward_bucket_blocks, params.blocks_per_epoch)`，按 `u128` 算 **`to_bond = min(cap.saturating_sub(B), floor(u128(R) × u128(params.earned_bond_ratio_bps) / 10_000))`**、`to_queue = R - to_bond`（`5_000 bps` 时即 `floor(R / 2)`，奇数余 `1 lemma` 归 `0x33`）；`to_bond > 0` 时更新 `0x32 || node_id -> [B + to_bond]`；`to_queue > 0` 时算不可变分桶成熟高 **`mature_blk = floor((h + params.blocks_per_epoch + W_eff - 1) / W_eff) × W_eff`** 并累加至 **`0x33 || u64_be(mature_blk) || node_id || 0x01[node_id].reward_wallet -> [amount_lemma]`**（若该收益源自历史跨任期，则直接用 `origin_reward_wallet` 键尾，天然跨任期物理隔离！已写入的绝对 `mature_blk` 绝不因日后 LIP 变更参数而改写）；
> 3. **已正常离册的迟到收益**（`node_id ∉ 0x01` 且 `node_id ∉ 0x03`）：调用方传入该收益产生任期所冻结的原始收款钱包 **`origin_reward_wallet`**（`0x02` 复审/打包/验题从目标交易锚定或立案时快照 `Roster[H_origin]` 读取，双签/争议举报从 `0x24.payout_wallet` 读取）；若 `0x02 || node_id` 尚存且 `0x02[node_id].reward_wallet == origin_reward_wallet` 则并入 `0x02[node_id].bond_lemma`（随原 `unlock_block` 不分桶一次性解锁），若 `0x02` 已结清或属另一旧任期钱包则直接打入 `0x31 || origin_reward_wallet`！**注**：`0x02` 退网锁仓永不分桶；任何因未决案冻结超期的 `0x02 / 0x33` 在最后一案结案后的首个合格块阶段 5 立即一次性兑付。

### 6.1 块内 8 阶段严格确定性执行流水线（含阶段 0 社会恢复、参数高度绑定与阶段 6.5 复审组庭更新）
给定前状态 `S[h - 1]` 与候选 `(BlockHeader[h], BlockBody[h])`（及其全部 `TxExecutionRecord` 永久附件；前置必验 `header.body_hash == SHA256(CanonicalCBOR(body))`），全网节点必须按以下 **严格不可交换的阶段** 顺序执行，任何非法输入导致整块被见证人拒绝（绝不静默跳过）：
> **参数高度唯一绑定表（闭合 `L3`）**：① **编译类交易（`0x01/0x03/0x20/0x22`）**的头校验、收录窗、基价 `base_rate`、棘轮 `ema_base_rate`、委员会 `(m, k)` 与静态资源上限（含 `storage_min_rate_per_kib_lemma`）均按 **`block_ref`** 解析；② **当块直通费用 `current_transfer_fee`、直通收录窗、块顶字节上限、控制/审计配额、DA 副本门槛与调价公式**一律在阶段 1 完成 LIP 激活后按 **`ProtocolParams::for_block(h)`** 解析；③ **已组庭复审案 `0x24`** 的 `(review_panel_size, review_quorum, panel_timeout_blocks)` 冻结于 **`panel_height`**，重抽时按新 `h` 切换；④ **已创建待付方案 `0x25`** 的 `payout_tier (INSTANT / MEDIUM / FLAGSHIP)`、`delay_blocks` 与 `requires_da` 冻结于 **`closed_block`**！

1. **阶段 1 · 社会恢复切换（阶段 0）、周期边界与 LIP Feature Gate 生效（`epoch(h) = h / params.blocks_per_epoch`，已删除 `0x05`）**：
   - **阶段 0（仅当 `h == halt_block + 1` 且公开 `recovery.toml` 生效时，`A07` 方案 A）**：先计算本块阶段 1 激活后的最终生效参数 `(eff_cap, eff_D = params.blocks_per_epoch, eff_W = min(params.reward_bucket_blocks, eff_D))`；按 §3.3 `recovery_view(halt_block, recovery.toml)` 替换 `0x01` 活跃花名册：消失老节点的 `0x32` 底仓迁入 `0x02` 于 `h + eff_D` 解锁，保留全部既有 `0x33` 原叶（原钱包与原到期高不变）；重返种子若在 `State[halt_block]` 存在 `0x02[node_id]`，强制已满足 `seed.reward_wallet == 0x02[node_id].reward_wallet`，删除该 `0x02` 叶、将 `min(B, eff_cap)` 迁回 `0x32[node_id]`，并将任何超额 `excess = B.saturating_sub(eff_cap) > 0` 一次划入 `0x33 || u64_be(ceil((h + eff_D) / eff_W) × eff_W) || node_id || seed.reward_wallet`；重置 `0x30.active_archives_sorted` 与 `audit_cursor = 0`；绝不回溯改写 `State[halt_block]`；
   - 若 `h % params.blocks_per_epoch == 0`（记 `E = h / params.blocks_per_epoch`，`B05` 方案 A 单次净额迁移 + 盲计票 2 态 `0x04`）：① 记录旧底仓上限 `old_cap`，按 **`lip_id` 严格升序**依次应用所有 `0x04` 中 `status == 2 (LOCKED_IN) && activate_at_epoch == E` 的 LIP 参数覆写（**若本机二进制不认识该 `lip_id`，立即 Fail-Closed 停机并报 `UPGRADE_REQUIRED`，绝不写入脏状态或投票分叉！**；认识者将其置为 `3 (ACTIVE)` 且永久保留 `activate_at_epoch = E`；LIP 禁止修改 `blocks_per_epoch`），算出本块**最终生效参数 `(final_cap, final_D = params.blocks_per_epoch, final_W = min(final_W, final_D))`**：生产网硬校验 `final_cap ≥ MIN_EARNED_BOND_FLOOR_LEMMA (25 QED)`——仅当 **`final_cap < old_cap`** 时按 `node_id` 升序扫描在册未吊销节点 `0x32`（跳过阶段 0 已截断的新迁回节点）**执行唯一一次净额迁移**：凡 `B > final_cap` 者置 `0x32[node_id] = final_cap` 并将 `excess = B - final_cap` 划入 `0x33 || u64_be(ceil((h + final_D) / final_W) × final_W) || node_id || 0x01[node_id].reward_wallet`；② 同步激活 `activate_at_epoch == E` 的 `mathlib-manifest` 底座（`signal_start_epoch / signal_expire_epoch` 严格留在客户端本地信号策略中，绝不在状态树写入 `SIGNALING / EXPIRED` 叶，确保投票未达标流产时新老节点状态根 100% 一致！）。
   - **随后计算本块唯一共享直通费与棘轮快照（修复 `L3` 时序！）**：使用阶段 1 激活后的最终 `params_h = ProtocolParams::for_block(h)` 计算 **`current_transfer_fee = floor(u128(params_h.transfer_base_fee_lemma) × u128(S[h-1].0x30.transfer_mult_bps) / 10_000) as u64`** 与 **`ema_prev = S[h-1].0x30.ema_base_rate`**（供阶段 2 `0x02`、阶段 3 `0x10/0x11/0x21` 与阶段 5b `0x23` 统一共享；前块头 `next_transfer_fee_lemma` 仅作未发生 LIP 调参时的预估值！）。
2. **阶段 2 · 双签罚没、复审终裁与 `0x02 PROOF_CHALLENGE` 唯一立案通道（彻底移除 `trigger_kind == 2` 旁路）**：
   - 依序执行 `double_sign_slashes`（`0x66 DOUBLE_SIGN_REPORT`）：核验 `witness_id ∈ select_witnesses(block_height)`、两票规范序与 `LMR_WHISTLEBLOWER_V1` 举报签名，按持久化去重键 `0x06 || SHA256(CanonicalCBOR([witness_id, block_height, round, step]))` 幂等防重（仅首次有效）；立即扫清该 `node_id` 当前尚存的全部 `0x32` 底仓、`0x02` 退网锁仓与全部 `0x33` 未成熟叶并永久写入 `0x03` 吊销表（绝不受 4 席守卫阻挡）：`bounty = floor(slashed / 2)` 直接入账至 `whistleblower_node_id` 对应 `reward_wallet`（按 `Roster[h-1]` → `0x02[h-1]` → `Roster[block_height - 1]` 顺序查找），余数 `slashed - bounty`（含奇数 1 lemma）永久销毁；
   - 依序执行 `resolved_disputes`（`0x56 ReviewCert`，仅对处于 `2 (IN_REVIEW)` 且 **`ruling.panel_height == case.panel_height && ruling.panel_epoch == case.panel_epoch`** 的 `case_id` 执行一次；校验 `votes` 全部属于 `select_reviewers(case.panel_height, case.panel_epoch, ...)` 且 **`votes.len() ≥ params.review_quorum`** [V1 `≥ 4/5`]）：
     - `UPHELD_COMMITTEE_LIE`：校验 `offending_nodes` 非空且 100% 属于本案 `case.at_risk_nodes_sorted`；扫清 `offending_nodes` 各自当前尚存的全部 `0x32`、`0x02` 与全部 `0x33` 余额（`floor(slashed / 2)` 直接打入 `case.payout_wallet`，余数永久销毁）并永久写入 `0x03` 吊销；
     - `UPHELD_*` 共用分支（覆盖 `UPHELD_COMMITTEE_LIE` 与 `UPHELD_KERNEL_OR_EXPORT_BUG`）：
       - **统一原路全额退还 `case.bond_lemma` 挑战押金并将 `0x24.bond_lemma = 0`**；
       - **若目标 `T = case.target_tx_cid` 为 `0x15` 恶意拒单叶（`FALSE_REJECT_PROOF`）**：将 `0x15[T].reject_kind` 永久置为 **`0 (REVOKED_FALSE_REJECT)`** 标记已平反防二次挑战（零 `0x11` / 目标变更；若裁决为 `UPHELD_COMMITTEE_LIE`，`50%` 罚没赏金归挑战发起方 `case.payout_wallet`，若为 `UPHELD_KERNEL_OR_EXPORT_BUG` 则仅退还挑战押金；受害者以新 `seq_num` 重提）；
       - **若目标 `T` 为 `0x11` 已确认产物**：置 `0x11[T].orig_revoked = true`、`0x11[T].status = 3 (REVOKED_UNSOUND)`——若 `T` 为 `0x03` 补丁且其根 `0x11[root].active_patch_cid_opt == Some(T)`，则将 `0x11[root].active_patch_cid_opt` 置回 `None`（绝不误删已切换至更新补丁 `P2` 的指针！解决 `C03`）；随后按**有效活跃依赖图 `effective_deps(X) = 0x11[active_version(X)].used_dep_cids_sorted`** 沿反向闭包执行全图唯一固定点重算（`self_bad(X) = {X}` 若 `X.orig_revoked && X.active_patch_cid_opt == None` 否则 `∅`；`taint_reasons(X) = self_bad(X) ∪ ⋃_{U ∈ effective_deps(X)} taint_reasons(U)`；状态按 `self_bad → 3 (REVOKED)` > `taint_reasons != [] → 2 (TAINTED)` > `active_patch != None → 4 (HEALED)` > `1 (CONFIRMED)` 唯一导出，解决 `C03`！）。对全部受波及目标移出本 `case_id`，严格按**阶段 4 末尾《闭合与撤销写集矩阵（`A02` 改良方案 A+）》**执行：
         - **尚存在未付 `0x25` 方案（未付取消）**：**删除该 `0x25` 叶**，保留完整父/子 Escrow 与原 `reopen_epoch`，清空 **`winning_route_opt = None`、`closed_by_tx_opt = None`** 及旧候选，将 `G` 恢复未闭合态（`reopen_epoch == 0 ? 1 (OPEN) : 6 (REOPENED)`），并**递归恢复该方案不可变快照 `roll_up_subgoals_sorted` 中全部 `PENDING_SUPERSEDE` 子孙**为各自未闭合态（`sg.reopen_epoch == 0 ? 1 (OPEN) : 6 (REOPENED)`，保持空候选与完整独立 Escrow）；若原胜出路线 `W` 的桥接 `bridge_tx_cid` 被撤销则置 `3 (DEAD)`，否则若无 `REFUTED` 子目标则将 `W` 从 `2 (WON)` 恢复为 `1 (ACTIVE)` 且 `first_ready_block_opt = null`（有 `REFUTED` 子目标则置 `4 (REFUTED_SUBGOAL)`）；**因落败 `ACTIVE` 路线在冷静期本就保持 `1 (ACTIVE)`（`first_ready_block_opt = null`），无需反向重扫且绝不会复活任何此前因桥撤销已入 `3 (DEAD)` 的路线！**；若 `T` 为任意 `0x22` 桥接则该路线永久置 `3 (DEAD)` 且 `first_ready_block_opt = null`；若某子目标被撤销导致其所属路线离开全绿，清空该路线 `first_ready_block_opt = null`（若为子目标证伪被撤销且桥健全、无其余 `REFUTED` 子目标，路线从 `4 (REFUTED_SUBGOAL)` 恢复 `1 (ACTIVE)`）；
         - **已放款完毕（无 `0x25` 叶且目标已闭合结清，重开）**：将 `G` 置为 `6 (REOPENED)`、**`reopen_epoch += 1`**、清空 **`winning_route_opt = None`、`closed_by_tx_opt = None`** 与旧代候选/承诺，绝不重铸新币；原胜出路线若桥接本身被吊销置 `3 (DEAD)`，仅子目标被吊销且桥健全、无 `REFUTED` 子目标则恢复 `1 (ACTIVE)` 且 `first_ready_block_opt = null`；
     - `DISMISSED`：从受波及目标 `blocking_case_ids_sorted` 中移除本 `case_id`；没收全部 `case.bond_lemma`（`reviewers_pool = floor(case.bond_lemma / 2)` 按 `votes` 升序 `divmod` 均分予实际签票复审者调用 `credit_node_reward`，余数 `case.bond_lemma - reviewers_pool` [含奇数 1 lemma] 永久销毁，并置 `0x24.bond_lemma = 0`）；
   - 依序登记 `filed_disputes`（硬顶 `≤ 64` 笔，每项为已签 `0x02 PROOF_CHALLENGE` `TxHeader`，强制同一 `target_tx_cid` 同时至多 1 笔未决案，确定性递增 `case_nonce` 并算 `case_id = SHA256(CanonicalCBOR(["LMR_CASE_V1", target_tx_cid, case_nonce]))`）：
     - 完整校验钱包签名、全账户单一 `u64` 滑窗未消费（`seq_num ∈ [base_seq + 1, base_seq + 64]`）、`h ∈ [block_ref + 1, block_ref + params.tx_inclusion_window_blocks]`、目标合法性（① `challenge_kind ∈ {1..4}`：`0x11[target_tx_cid]` 存在、`tx_kind ∈ {0x01, 0x03, 0x22}` 且 `status != 3 (REVOKED_UNSOUND)`；② `challenge_kind == 5`：`0x15[target_tx_cid]` 存在且 `reject_kind ∈ {1..5}`）；**100% 仅依赖当前状态树 `S[h-1]` 自包含读取目标 `target_cu = leaf.cu_declared` 与 `S_signers = leaf.signers_sorted`（零历史区块/历史名册依赖，彻底消灭检查点同步死锁！）**，实算按被挑战算力挑战押金 **`required_bond = max(u128(params.challenge_min_bond_lemma), u128(params.challenge_cu_multiplier) × u128(target_cu) × u128(ema_prev)) as u64`**，校验 `hdr.max_bond_lemma ≥ required_bond`、`max_fee_lemma ≥ current_transfer_fee` 与实时余额 `≥ current_transfer_fee + required_bond`，消费 `seq_num` 并推进连续 `base_seq`、按当块 `current_transfer_fee` 扣直通费（不计入 `U_tr`；基础费 `params.transfer_base_fee_lemma` 半烧半归 `orig_proposer_id` 走 `credit_node_reward`、附加费全烧）并锁 `required_bond` 写入 `0x24.bond_lemma`；冻结 `payout_wallet = hdr.sender`、`review_foundation = hdr.foundation`、`at_risk_nodes_sorted = S_signers`、`excluded_nodes_sorted = S_signers`、`excluded_wallets_sorted`（各 `v ∈ S_signers` 在当前 **`Roster[h-1] ∪ 0x02[h-1]`** 的钱包并集并入 `{hdr.sender}`）；
     - 若目标为 `0x11`，将 `case_id` 写入所有沿有效反向闭包及各目标 `0x21.deps_lock` 反向索引受波及且尚有未付 `0x25` 方案的目标的 `blocking_case_ids_sorted`（**闭合 `H-3`**：确保先建单后立案与先立案后建单对仅存于题面的 `U` 阻断结果 100% 一致；立案头与 `blob_index = 0..=32` 附件通过 `filed_block` 区块 `filed_disputes` 定位恢复，**绝不修改 `0x21.status`，状态与阻断集完全正交！**）；新案暂置 `status = 1 (PENDING_PANEL), panel_height = 0, panel_epoch = 0`，统一交由阶段 6.5 按结算后 `Roster_after_phase6` 决定组庭。
3. **阶段 3 · 常规直通账本与原子质押入册（`ledger_txs` 前段：`0x10 / 0x11 / 0x21 / 0xF0` · 单一全账户 `u64` 滑窗）**：
   - 校验 `BlockBody.ledger_txs` 严格分区有序：**全部非 `0x23` 常规直通交易（前段）必在全部 `0x23 GOAL_COMMIT`（后段，交由阶段 5b 受理）之前**（任何交错均判整块非法）；沿用阶段 2 前已预计算的本块唯一 `current_transfer_fee`；初始化本块空列表 `phase3_joined_nodes = []`（新入册硬顶 `≤ 16` 笔/块）；
   - 按 `ledger_txs` 前段显式顺序，对每一笔常规直通交易执行统一三步原子提交：
     1. 校验钱包签名、全账户统一 `u64` 滑窗 **`seq_num ∈ [base_seq + 1, base_seq + 64]`** 且位图未置位、`h ∈ [block_ref + 1, block_ref + params.tx_inclusion_window_blocks]` 与实时余额充足；
     2. 应用业务转移：收费三类（`QED_TRANSFER / NODE_BOND / GOAL_SPONSOR`）校验 `max_fee_lemma ≥ current_transfer_fee` 并实扣 `current_transfer_fee`（基础费 `params.transfer_base_fee_lemma [2_000_000]` 50% 销毁 + 50% **逐笔**调用 `credit_node_reward(orig_proposer_id, ...)`；超额拥堵附加费 100% 销毁）；`QED_TRANSFER` 校验 `to_wallet != sender && amount > 0` 与严格 `memo_opt: Option<u64>`（零状态写入）并划转；**`0x11 NODE_BOND`**：按 §1.4b 校验余额 `≥ current_transfer_fee + amount_lemma` 并扣款划入 `0x32 || node_id`（`amount > 0` 时）——若 `register_opt == Some(spec)` 则核验本块新入册计数 `< params.max_joins_per_block`、`amount_lemma == params.earned_bond_floor_lemma`、`derive_node_id(spec.auth_pubkey) == node_id`、`node_id ∉ 0x01 ∪ 0x02 ∪ 0x03 ∪ phase3_joined_nodes`、`spec.seed_pubkey` 唯一、`LMR_NODE_REG_V1` 与 `LMR_BLS_POP_V1` 后追加至 `phase3_joined_nodes`（于阶段 6c 写入 `0x01`）；若 `register_opt == None` 则核验 `node_id ∈ 0x01 && !slashed_phase2 && amount_lemma ≥ 1 && current_bond + amount_lemma ≤ params.earned_bond_floor_lemma` 并增量补仓；`GOAL_SPONSOR` 校验目标为 `OPEN/REOPENED` 且 `amount ≥ max(1 QED, 1_000 × u128(ema_prev))` 并入池；`0xF0 DEVNET_AIRDROP`（仅 `DEVNET`，生产网整块非法）**条件建叶 + 无条件入账**：若 `0x31 || recipient` 不存在则建叶 `[0, 0, 0, null]`，随后无论是否已存在均向其记账 `+1 tQED` 并计入 `minted[h]`；
     3. **原子消费发送方 `header.sender` 的单一全账户 `u64` 位图并连续推进 `base_seq`**（只要 `0x31` 4 槽任一非零/非空即必留叶，余额归零绝不重置序号位图！）。
4. **阶段 4 · 编译类执行记录 `executed_tx_refs`、4 动作写集、竞争剔除与同块 DA 达标回填（解决 `C01–C05 / C07 / C17 / N04 / A02 / A04 / M03`）**：
   - **先依序执行 `executed_tx_refs[exec_idx]`**（使同块 PASS 交易可于本阶段末立即可入 `da_confirmed_txs`，解决 `N04`！）：核验 `TxHeader.sig`、全账户单一 `u64` 滑窗 **`seq_num ∈ [base_seq + 1, base_seq + 64]`** 未消费、`h ∈ [block_ref + 1, block_ref + params.tx_inclusion_window_blocks]`、目标 `tx_cid` 未曾执行（`!executed_before(tx_cid)`）、`OutcomeCert` 全部签名来自同一 `attempt` 并属于 §6.3 `select_committee`、满足 `required_votes`；
   - **4 类动作 × PASS/REJECT 唯一实时前置与写集矩阵（解决 `C01 / C03 / C07 / C17`）**：
     - 对所有 `PASS` 交易，**全部 4 类动作均须在当前实时状态重查 `tx_header.deps_lock` 每一项 `dep_cid` 均存于 `0x11`（含本块更早 `PASS`）、满足 `0x11[dep_cid].tx_kind == 0x01`（严禁直接引用 `0x03 / 0x20 / 0x22`！）且当前 `status ∈ {1 (CONFIRMED), 4 (HEALED)}`（`taint_reasons_sorted == []`）**，并按动作校验专属前置（`0x01`：`0x12/0x13` 均空闲、`U_*` 命名空间合法、若带 `goal_close` 则目标仍为 `OPEN/REOPENED` 且 `reopen_epoch` 匹配、若匹配 `0x23` 则 `revealed_by_opt == None`、若入暂缓队列则长度 `< 16`；`0x03`：目标为 `0x01` 根且当前 `status ∈ {2 (TAINTED), 3 (REVOKED_UNSOUND)}`；`0x20`：`goal_id` 空闲；`0x22`：父目标 `OPEN/REOPENED`、`depth < 16`、全部 `subgoals` ID 原子唯一空闲）。若先到交易已使某旧 `PASS` 前置失效，提议人**必须在构块时剔除该失效 `PASS`（0 扣费、0 序号消费，硬塞入块整块非法！）**。
     - **原子扣费与逐笔分账（`M03` 方案 A + `ema_base_rate[block_ref]` 单边向上棘轮）**：取锚定块棘轮 `ema_ref = ema_base_rate[block_ref]`（`block_ref == 0` 取创世 `1_000_000`，其余直读 `Block[block_ref].header.next_ema_base_rate`），`u128` 算 `F_base = cu × base_rate[block_ref]`、`F_tip = cu × tip`、`total_raw_bytes = ∑ b.raw_bytes`、`stor_rate = max(params_at(block_ref).storage_min_rate_per_kib_lemma [500_000], floor(ema_ref / 2))`、`F_storage = ceil(total_raw_bytes / 1024) × stor_rate`、`total_fee = F_base + F_tip + F_storage`；`action_principal`（仅 `PASS` 时：`0x20` 为 `initial_escrow_lemma ≥ max(1 QED, 1_000 × u128(ema_ref))`、`0x22` 为 `sincerity_deposit_lemma == max(5 QED, 5_000 × u128(ema_ref))`，其余与全部 `REJECT` 为 `0`）；**校验 `sender.balance ≥ total_fee + action_principal` 后原子扣除**（揭示交易本身先验资扣费、后在写集退押，解决 `B07`）、消费单一全账户 `u64` 位图并推进连续 `base_seq`；全部 `F_storage` 汇入 `block_storage_fees_pool` 交阶段 7 结算（令 `signers_sorted = [a.checker_node_id for a in outcome_cert.attestations]`）：
       - `PASS`：`burn_base = floor(F_base / 10)`，`R_comp = (F_base - burn_base) + F_tip`，`proposer_share = floor(R_comp × 5 / 100)` **逐笔**调用 `credit_node_reward(orig_proposer_id, ...)`，余池 `R_comp - proposer_share` 按 `attestations` 升序 `divmod` **逐笔**调用 `credit_node_reward(checker_i, wallet_at(block_ref, checker_i), share_i, h)`；
       - `REJECT (reject_kind ∈ {1..5})`：`burn_base = floor(F_base / 2)`，其余逐笔分配一致；**仅写入 4 槽拒单防重叶 `0x15 || tx_cid -> [h, reject_kind, cu, signers_sorted]`（绝不写 `0x11 / 0x12 / 0x13` 或任何目标状态！解决 `C07`）**；
       - `REJECT (reject_kind == 6 [RESOURCE_LIMIT_EXCEEDED])`：`proposer_share = floor((F_base + F_tip) × 5 / 100)` 逐笔调用 `credit_node_reward`，`burn_comp = (F_base + F_tip) - proposer_share`（~`95%` 销毁），**Checker 分成 `0`**；同样写入 **`0x15 || tx_cid -> [h, 6, cu, signers_sorted]`** 防重！
     - **4 类动作 `PASS` 逐叶写集与精确 `exported_decls_hash`（解决 `C01 / C03 / C17 / A02` · 12 槽自包含 `0x11`）**：
       - **统一声明摘要函数（`A02`）**：对全部 4 类 `PASS` 交易，`0x11.exported_decls_hash` 一律采用同一规范函数 **`SHA256(CanonicalCBOR(outcome.exported_decls))`**（其中 `outcome.exported_decls` 为 §3.2 按 `name` UTF-8 升序去重的 3 元组数组 `Vec<[name: String, kind: u8, type_hash: Hash32]>`；`0x20 / 0x22` 恒传入空数组 `[]` 得同一空数组摘要）；
       - **`0x01 PROOF_SUBMIT`**：写 12 槽 `0x11 || tx_cid -> [0x01, 1, foundation, stub_cid, SHA256(CanonicalCBOR(outcome.exported_decls)), used_dep_cids, [], None, false, sender, cu, signers_sorted]`、`0x12 || module_name -> [tx_cid]`、逐项 `0x13 || decl.name -> [tx_cid]`；若带 `goal_close` 则按 §1.8 严格时序键执行首次揭示退押/暂缓写入或**直交即时闭合**（无更早未揭示承诺阻断且为最小 `cand_key` 时当场闭合目标并退还其余所有 `0x23` 承诺押金，先于阶段 5 没收，解决 `C02 / M02`！；若目标为子目标且以 `REFUTED` 闭合，将其所属 `ACTIVE` 路线置 `4 (REFUTED_SUBGOAL)` 并清空 `first_ready_block_opt = null`；**全部父目标自动路线闭合统一留待阶段 5a-2 自底向上循环执行**，确保同块后序 `exec_idx` 的直交闭合 [`sub_order = 0`] 永不被前序叶子自动路线闭合 [`sub_order = 1`] 抢先挤掉！）；
       - **`0x03 PROOF_PATCH`**：写 `0x11 || patch_cid -> [0x03, 1, foundation, stub_cid, SHA256(CanonicalCBOR(outcome.exported_decls)), used_dep_cids, [], None, false, sender, cu, signers_sorted]`（不写新 `0x12/0x13`），置 `0x11[root].active_patch_cid_opt = Some(patch_cid)`，按上述**有效依赖图固定点公式**重算 `root` 及其反向闭包全部节点的 `taint_reasons_sorted` 与 `status`（`D` 的补丁用干净依赖替换坏根 `R` 后，`effective_deps(D) = P.used_dep_cids` 不再含 `R`，故 `D.taint_reasons_sorted = []`、`D.status = 4 (HEALED)`！解决 `C03`）；
       - **`0x20 GOAL_CREATE`**：写 `0x11 || tx_cid -> [0x20, 1, foundation, null, SHA256(CanonicalCBOR([])), used_dep_cids, [], None, false, sender, cu, signers_sorted]`（不写 `0x12/0x13`），创建 `0x21 || goal_id -> [null, foundation, content_manifest[0].cid, deps_lock, 1 (OPEN), 0, initial_escrow_lemma, null, null, [], []]`；
       - **`0x22 GOAL_DECOMPOSE`**：写 `0x11 || bridge_tx_cid -> [0x22, 1, foundation, null, SHA256(CanonicalCBOR([])), used_dep_cids, [], None, false, sender, cu, signers_sorted]`（`used_dep_cids` 为全部子题面与桥接直接引用上游之并集，不写 `0x12/0x13`），将 `sincerity_deposit_lemma`（常态 `5 QED`）注入 `0x21[parent_goal_id].escrow_lemma`，计算 **`route_id = SHA256(CanonicalCBOR(["LMR_ROUTE_V1", bridge_tx_cid]))`** 写 `0x22 || route_id -> [parent_goal_id, bridge_tx_cid, sender, bridge_weight_bps, subgoals, 1 (ACTIVE), null]`，并对每项 `subgoals[i]` 写 `0x21 || subgoals[i].goal_id -> [Some(parent_goal_id), foundation, content_manifest[i+1].cid, deps_lock, 1 (OPEN), 0, 0, null, null, [], []]`。
   - **闭合唯一派生公式、统一解锁高初始化与闭合/撤销写集矩阵（解决 `C04 / C10 / A02 [改良 A+] / A04`）**：
     - **精确 `close_event_id` 与 `plan_id` 公式（`A02`）**：
       - 直接闭合（`0x01` 根交易 `closing_tx_cid`，**绝不用补丁 CID 替代根 CID**）：**`close_event_id = SHA256(CanonicalCBOR(["LMR_CLOSE_DIRECT_V1", closing_tx_cid]))`**；
       - 自动路线闭合（胜出 `route_id`）：**`close_event_id = SHA256(CanonicalCBOR(["LMR_CLOSE_ROUTE_V1", route_id]))`**；
       - 统一方案键：**`plan_id = SHA256(CanonicalCBOR(["LMR_PAYOUT_V1", G.goal_id, G.reopen_epoch, close_event_id]))`**（目标与代次仅存于 `LMR_PAYOUT_V1` 外层，不包含闭合高度，重开后因 `reopen_epoch` 递增天然防撞）。
     - **核心交易集冻结与更新边界（`A04`）**：直接闭合时 **`core_tx_cids_sorted = sorted_dedup([root_closing_tx_cid] ∪ active_patch_opt(root_closing_tx_cid))`**（若闭合时暂缓直交已生效自愈补丁，补丁一并纳入核心 DA 与旗舰外审集合！）；自动路线闭合时 `core_tx_cids_sorted` 为胜出子树全部桥接 + 全部叶子 + 各自当前活跃补丁的去重升序并集。**`core_tx_cids_sorted` 于 `0x25` 建单瞬间冻结**用于 DA 与外审校验；若冷静期内发生补丁替换，跨路线补偿依赖集 `D_win` 与有效版本 `active_version` 按阶段 5a 放款时 **`view_at_payout`** 动态重读。
     - **统一解锁高辅助函数 `init_unlock_block(closed_block, delay_blocks, core_tx_cids_sorted)`（`A04` · 阶段 4 建单、阶段 4 末 DA 回填与阶段 5a 建单共用）**：记动态秒放门槛 **`instant_threshold = min(100 QED, params.earned_bond_floor_lemma)`**（`25 QED` 创世期即 `25 QED`，未来 LIP 升至 `100 QED` 即 `100 QED`）；若 `delay_blocks == 0`（`total_payout < instant_threshold`）返回 `Some(closed_block)`；否则若 `core_tx_cids_sorted` 每一项均已存在 `0x14` 叶，立返 **`Some(max(closed_block, max_{cid ∈ core} 0x14[cid]) + delay_blocks)`**，反之返回 `None`（一旦写入 `Some(u)` 永不改写）。
     - **闭合与撤销写集矩阵（`A02` 改良方案 A+ · `DEAD` 严格单调不可逆）**：
       | 转换事件 | `0x21` 闭合互斥指针与状态 | `0x22` 路线状态与 `first_ready_block_opt` | `0x23 / 0x25` 与落败子题处置 |
       | :--- | :--- | :--- | :--- |
       | **直交闭合 `G`** | `status ∈ {4,5}`；`winning_route_opt = None`、`closed_by_tx_opt = Some(root_tx_cid)` | `G` 下所有 `ACTIVE` 路线**保持 `1 (ACTIVE)` 且清 `first_ready_block_opt = null`**；既为 `3 (DEAD)` 或 `4 (REFUTED_SUBGOAL)` 者不变 | 立即退还 `G` 及所有落败未解 `OPEN/REOPENED` 子孙的 `0x23` 押金并删叶、清候选；落败未解子孙置 `2 (PENDING_SUPERSEDE)`；建 `0x25` 并调 `init_unlock_block` |
       | **路线 `R` 闭合 `G`** | `status = 4 (PROVED)`；`winning_route_opt = Some(R)`、`closed_by_tx_opt = None` | 胜出路线 `R` 置 **`2 (WON)`** 且清 `first_ready_block_opt = null`；其余落败 `ACTIVE` 路线**保持 `1 (ACTIVE)` 且清 `first_ready_block_opt = null`** | 同上（单点退押防重，已独立闭合子孙保持独立不卷入 `roll_up_subgoals_sorted`） |
       | **冷静期取消未付 `0x25`** | 删 `0x25`；清 `winning_route_opt = None`、`closed_by_tx_opt = None`；`G` 及 `roll_up_subgoals_sorted` 逐个按原代次恢复 `reopen_epoch == 0 ? 1 : 6`（保留 Escrow 与代次） | 若原胜出路线 `R` 桥未撤销且无 `REFUTED` 子题，恢复 `2 (WON) → 1 (ACTIVE)`（`first_ready_block_opt = null`）；若桥撤销置 `3 (DEAD)`；落败路线在冷静期原状保留，**零回溯复活 `DEAD` 风险！** | 删除 `0x25`，保持空候选等待新提交 |
       | **放款兑付 `0x25`** | 删 `0x25`；`G.escrow_lemma = 0`；`roll_up_subgoals_sorted` 全部置终态 **`7 (SUPERSEDED)`**（`escrow_lemma = 0`） | 凡含 `≥ 1` 个新转 `7 (SUPERSEDED)` 子题的落败路线**不可逆置为 `3 (DEAD)`**（`first_ready_block_opt = null`）；若某落败路线全部子题均已独立 `4 (PROVED)`（零 `SUPERSEDED`）则保持 `1 (ACTIVE)` | 按阶段 5a-3 精确分账；承诺已在冻结时清退绝不二次退押 |
       | **已付后撤销重开** | `G.status = 6 (REOPENED)`、`reopen_epoch += 1`；清 `winning_route_opt = None`、`closed_by_tx_opt = None` | 桥被撤销置 `3 (DEAD)`；仅子题被撤销且桥健全、无 `REFUTED` 子题则原胜出路线恢复 `1 (ACTIVE)`（`first_ready_block_opt = null`） | 清旧代候选与承诺，绝不重铸新币 |
     - 建 `0x25` 时同步沿 `effectiveDeps(view, core_tx_cids_sorted)` 及所关目标（与冻结子目标）之 `0x21.deps_lock` 保守并集（闭合 `H3`：零额外状态树字段！）继承全部活跃 `blocking_case_ids` 写入 `G.blocking_case_ids_sorted`；记 `instant_threshold = min(100 QED, params.earned_bond_floor_lemma)`，**在建单当刻冻结 `payout_tier`（`0=INSTANT [< instant_threshold]` / `1=MEDIUM [< 10_000 QED]` / `2=FLAGSHIP [≥ 10_000 QED]`）与 `delay_blocks`**（`0` / `medium` / `flagship`）并调 `init_unlock_block` 立即落盘 `unlock_block_opt`（修复 `J6`：后续 LIP 调仓绝不回溯改变已创建 `0x25` 的档位与 DA 要求！）；
   - **随后在阶段 4 末尾校验 `da_confirmed_txs` 并回填 `unlock_block_opt`（解决 `N04 / A04 / A2`）**：核验 `da_confirmed_txs` 严格升序去重、均存在于 `0x11`（含本块刚通过的 `PASS`！）且尚未建 `0x14` 叶（签者来自 `active_archives[h-1] \ slashed_phase2` 且满足 `≥ min(params.da_required_copies, M_arch)` 名不同 `archive_node_id`），写入 `0x14 || tx_cid -> [h]`，并扫描全部 `unlock_block_opt == None` 的现存 `0x25` 方案：调用同一 `init_unlock_block(plan.closed_block, plan.delay_blocks, plan.core_tx_cids_sorted)`，若全部核心已有 `0x14` 叶即刻锁定绝对 `unlock_block_opt`！
5. **阶段 5 · 三步有序结题兑付、`<= h` 幂等清账与后置承诺受理（解决 `A02 / A03-A / A04 / B03 / B07 / C02 / C04 / C05 / C09 / C10 / E02 / J6`）**：
   - **阶段 5a 严格三子步（`A03` 方案 A · 保护独立子目标、彻底消除遍历顺序歧义！）**：
     1. **子步 5a-1 · 全局过期承诺整批没收**：按 `goal_id_utf8` 严格升序遍历**全部**仍处 `OPEN/REOPENED` 的目标，将其中所有 `expires_block == h && revealed_by_opt == None` 的 `0x23` 承诺押金整批没收进对应目标 `escrow_lemma` 并删除该 `0x23` 叶（已揭示待决承诺绝不没收）；
     2. **子步 5a-2 · 自底向上确定性固定点重检**：循环直至一整轮无新目标闭合——在每轮迭代中，将当前全部 `OPEN/REOPENED` 目标按 **`(goal_depth DESC, goal_id_utf8 ASC)`** 严格排序（使已独立证明的子目标必先于父目标闭合并保住独立奖池！）：对每个目标 `G` 先刷新其全部 `ACTIVE` 路线（若路线桥接健全未 `TAINTED` 且所有子目标均已 `4 (PROVED)` 且无污染/撤销，则在 `first_ready_block_opt == None` 时置 `Some(h)`；若桥接 `TAINTED` 则置 `null` 暂缓！），再按 §1.8 唯一 **`cand_key` 严格升序**（统一覆盖已揭示承诺、暂缓直交与就绪 `ACTIVE` 路线）检查首个未被更早未揭示承诺阻断的有效候选；一旦命中即按阶段 4 相同的写集矩阵、单点退押 Roll-Up 与冻结 `payout_tier` + **`init_unlock_block(h, delay, core_tx_cids_sorted)`**（解决 `A04`：若核心 DA 已齐，阶段 5a 当场锁定 `Some(max(h, max_da) + delay)` 而无需拖至 `h + 1`！）创建 `0x25` 方案；
     3. **子步 5a-3 · 按 `plan_id` 原始字节升序兑付（读取 `0x25` 冻结 `payout_tier`，修复 `J6`！）**：扫描全部现存 `0x25` 未付方案，凡满足 **`unlock_block_opt == Some(u) && h >= u && G.blocking_case_ids_sorted.is_empty() && (plan.payout_tier == 0 || (all_core_da_confirmed && (plan.payout_tier == 1 || external_review_seats_at(Roster[h-1], plan) >= params.review_panel_size)))`** 者即刻原子兑付、将 `G.escrow_lemma = 0` 并**删除该 `0x25 || plan_id` 叶**（说明：`payout_tier == 0` 在建单当刻满足 `< min(100 QED, bond_cap)`，当块秒到 [注：LIP 上调 `bond_cap` 后老节点追补差额前实际可罚额仍按实缴计，详见 `SPEC-04 §1.2`]；`payout_tier == 1` 中档须满冻结 `delay_blocks` + 核心 DA 达标、免外审池硬锁；`payout_tier == 2` 旗舰须满冻结 `delay_blocks` + 核心 DA + 合格外审节点数 `≥ params.review_panel_size` [V1 `≥ 5`，建单前宜预检 `core_foundations` 代数交集防 `> 4` 代交集为空，闭合 `H2`！]；`external_review_seats_at` 直接从 `S[h-1]` 自包含的 `0x11` 读出 `sender` 与 `signers_sorted`，在 `Roster[h-1]` 上筛选 `v.leave_deferred == false && core_foundations ⊆ v.supported_foundations` 并排除全部 `core_tx_cids_sorted` 实际签者、其在 **`Roster[h-1] ∪ 0x02[h-1]`** 的全部 `reward_wallet` 及各核心交易 `sender` 钱包）：
        - 放款生效瞬间，将本方案 `roll_up_subgoals_sorted` 中全部 `PENDING_SUPERSEDE` 子目标置为终态 **`7 (SUPERSEDED)`（`escrow_lemma = 0`）**，并将 `G`（及递归涉及子目标）中**所有包含 `≥ 1` 个 `SUPERSEDED` 子目标的落败路线不可逆置为 `3 (DEAD)`**（`first_ready_block_opt = null`；若某落败路线全部子目标均独立 `PROVED` 则保持 `1 (ACTIVE)`，遵循 `A02` 改良方案 A+），100% 余额并入 `G` 的胜出总池；
        - **唯一整数化自顶向下分账（`C05 / C10 / E01 / E02 / A04` · 递归子树穿透模式二 + `SCALE = 10^12` 逐节点封顶纯同比归一化）**：
          1. **跨路线递归子树穿透补偿**：令 **`view_at_payout`** 为本块放款瞬间（阶段 4 + 阶段 5a-2 闭合完成后）的最新状态视图，定义 **`effectiveDeps(view_at_payout, seeds)`** 为以 `seeds` 为起点（**包含 `seeds` 自身**）沿 `effective_deps(view_at_payout, cid)` 的完整上游传递闭包，记 `D_win = effectiveDeps(view_at_payout, winning_core_roots)`（**闭合 `H-3`**：`winning_core_roots` 从胜出根交易与胜出桥/叶子 CID 重新沿 `view_at_payout` 取当前有效补丁版本 `active_version`，绝不把已遭替换的旧补丁 `P1` 原样塞作种子！）。对任意目标节点 `X` 定义两遍纯整数确定性函数 `eval_demand(X, exclude_route_opt, D_win)`：
             - **整块命中截断（仅当 `X != G` 且 `X.status == 4 (PROVED)`；`REFUTED` 子目标返回 `0` 不受跨路线补偿）**：若 `X` 为直接闭合且 `{X.closed_by_tx, active_version(view_at_payout, X.closed_by_tx)} ∩ D_win ≠ ∅`，或 `X` 为拆题闭合且 `X` 胜出子树的**全部胜出叶子**（每个叶子 `L` 满足 `{L, active_version(view_at_payout, L)} ∩ D_win ≠ ∅`）均命中 `D_win`，则整块命中返回 `demand_scale = SCALE` 并**停止下钻**（分账时调用 **`distributeWinnerOnly(X, slice)`**，绝不对 `X` 再次嵌套执行跨路线补偿！）；
             - **未整块命中则递归下钻（覆盖 `PROVED` 局部引用及 `OPEN / REOPENED / PENDING_SUPERSEDE / SUPERSEDED`，解决 `A04`）**：遍历 `X` 全部非排除路线（根 `G` 排除胜出路线，下钻节点遍历全部路线含 `ACTIVE / WON / DEAD / REFUTED_SUBGOAL`）中 `weight_bps > 0` 的子目标 `sg`：算 `child_demand = eval_demand(sg, None, D_win)`，取 `eff_scale = floor(u128(sg.weight_bps) × child_demand.demand_scale / 10_000)`，保留 `eff_scale > 0` 项按 **`claim_id = SHA256(CanonicalCBOR(["LMR_CLAIM_V1", route_id, sg.goal_id]))`** 原始字节升序排列；令 `raw_sum = ∑ eff_scale`（`raw_sum == 0` 时返回 `demand_scale = 0` 不做除法），每层强制自相似封顶 `demand_scale = min(SCALE, raw_sum)`；*(注：`E02` 精度界——`SCALE = 10^12` 精度下连续 4 层 `1 bps = 10^-4` 乘积 `10^-16 < 10^-12` 向下归零；整块命中 `PROVED` 子目标触发有意的离散跳变以完整保护其胜出桥接与叶子作者。)*
             - **全树精确守恒拨款（显式分离补偿与胜出余额，解决 `A04`）**：根节点总补偿 **`total_comp = floor(u128(pool) × root_demand.demand_scale / SCALE)`**（`0%` 魔数保底），补偿分支自顶向下按 `share_i = floor(slice × eff_scale_i / raw_sum)` 切分，余数按 `claim_id` 升序给前 `rem` 项各 `+1 lemma`（整块命中叶调用 `distributeWinnerOnly(X, slice)`）；**根节点胜出剩余额明确以 `distributeWinnerOnly(G, pool - total_comp)` 全额拨付**（例：`pool = 101 lemma`、根补偿 25% 时补偿分支得 `25`、胜出分支得 `76`）；
          2. **`distributeWinnerOnly(X, slice)`（胜出份额逐层切分，`0 bps` 永得 `0`）**：若 `X` 为直接闭合（或 `REFUTED`），将 `slice` 100% 直接打入 `X.closed_by_tx.sender`；若 `X` 为拆题路线闭合，仅在 `weight_bps > 0` 的槽位集合（按 `[bridge_author, subgoals[0], ..., subgoals[m-1]]` 声明序过滤零权重槽）上算 `share_i = floor(slice × w_i / 10_000)`，余数逐 `1 lemma` 给前 `rem` 个正权重槽位，再对每个靠拆题闭合的 `PROVED` 子目标递归调用 `distributeWinnerOnly`，100% 逐人逐 `1 lemma` 守恒！
   - **幂等 `<= h && !blocked` 到期清账（解决 `C10`；已取消纯挂机现金滴灌，零纯挂机增发）**：
     - 扫描所有 `0x33 || u64_be(mature_blk) || node_id || reward_wallet -> [amount_lemma]`，凡满足 **`mature_blk <= h && !has_active_case_at_risk(node_id)`** 者直接打入键尾 `reward_wallet` 并删除叶（正常到期于桶边界批量结算；因未决案被冻结超期的条目在最后一案结案后的**首个合格清账块立即兑付，绝不等待下一桶边界**！）；
     - 扫描所有 `0x02 || node_id -> [reward_wallet, bond_lemma, unlock_block, auth_pubkey]`，凡满足 **`unlock_block <= h && !has_active_case_at_risk(node_id)`** 者直接打入 `entry.reward_wallet` 并删除叶（彻底消灭案件跨过 `unlock_block` 后底仓永久滞留队列的死锁！其中 `has_active_case_at_risk(node_id)` 精确定义为存在任意 `0x24` 未决案 [`status ∈ {1, 2}`] 满足 `node_id ∈ case.at_risk_nodes_sorted`）。
   - **阶段 5b · 零预演后置受理新增 `0x23 GOAL_COMMIT`（`ledger_txs` 后段，`B07` + `S[h-1].escrow` 曲线 A）**：全部本块结题、放款与到期清账完成后，按 `ledger_txs` 后段显式顺序（记录对应 `block_ledger_index`）依次执行每笔 `0x23 GOAL_COMMIT`（**阶段 3 转账到账、阶段 4 揭示退押与阶段 5a 赏金/收益兑付所得实时余额均可直接用于本阶段新承诺！**）：校验钱包签名、全账户单一 `u64` 滑窗未消费、`h ∈ [block_ref + 1, block_ref + params.tx_inclusion_window_blocks]`、目标实时处于 `1 (OPEN)` 或 `6 (REOPENED)` 且 `tx.reopen_epoch == goal.reopen_epoch`、同钱包该目标无在途承诺且该目标活跃承诺数 `< 16`、`window_blocks ∈ [params.goal_commit_window_blocks, params.max_commit_window_blocks]`；取**块前终局池额 `prev_escrow = S[h-1].0x21.get(goal_id).map(|g| g.escrow_lemma).unwrap_or(0)`**（对本块刚创建目标自然取 `0` 而落入静态/棘轮底线）实算 `required_dep = required_commit_deposit(h, prev_escrow, ema_prev, window_blocks)`，校验 `tx.max_deposit_lemma ≥ required_dep`、`max_fee_lemma ≥ current_transfer_fee` 及实时余额 `≥ current_transfer_fee + required_dep`；原子扣费（同阶段 3 逐笔调用 `credit_node_reward` 分流）并实锁 `required_dep` 建叶 `0x23 || commit_tx_cid`（`deposit_lemma = required_dep`, `expires_block = h + window_blocks`，同块 `sub_order = 2` 严格排在阶段 4/5a 候选之后）、消费单一全账户 `u64` 位图并推进连续 `base_seq`。
6. **阶段 6 · 块前归档切片、二段联合 4 席守卫、LIP 边界计票与阶段 6.5 单调组庭（解决 `C08 / C11` 方案 A `/ C12 / C15`）**：
   - **6a · 固定本块归档受检切片（统一为 `params.max_archive_audits_per_block`，彻底消除 `A1` 硬冲突！）**：若 `h % params.archive_audit_interval_blocks == 0`，**基于块前花名册 `Roster[h-1] \ slashed_phase2`** 取升序 `pre_archives = sorted([v.node_id | v ∈ Roster[h-1] \ slashed_phase2, v.is_archive])`：若为空则 `audit_slice = []`、`passed_archive_nodes` 必为 `[]`、`next_audit_cursor = 0`；否则 **`slice_cap = params.max_archive_audits_per_block`**（V1 默认 **`256`**；构块按字节动态预留，确保 `audit_slice` 全员举证均能编码进 `0x61`；千台级可经 Track 2 LIP 同步调高至 `512`），`start = audit_cursor[h-1] % pre_archives.len()`、`audit_slice = pre_archives[start .. min(pre_archives.len(), start + slice_cap)]`、`next_audit_cursor = (start + audit_slice.len()) % pre_archives.len()`；校验 `passed_archive_nodes` 严格升序去重且 **`passed_archive_nodes ⊆ audit_slice`**（当 `ArchivableList[h-1]` 为空时必须等于 `audit_slice`；未轮到者保持原活跃状态绝不误剔，若 `1,537` 台轮转周期 `35` 块 `> 30` 块租约，依赖常规心跳或其他活跃产出保活）。非审计块 `audit_slice = []`、`passed_archive_nodes = []`、`next_audit_cursor = audit_cursor[h-1]`。
   - **6b · 确定性续租、属性更新与 `0x07` 封存根落叶**：对本块有效活跃节点（`orig_proposer_id`、阶段 4 签票 Checker、`passed_archive_nodes`、`node_updates`）单次刷新 `lease_until_block = h + params.lease_expiry_blocks` 并应用 `node_updates`（`NODE_LEAVE > NODE_HEARTBEAT`；若某 `leave_deferred == true` 节点发来合法 `NODE_HEARTBEAT` 且未在 `dropped_nodes` 中，自动清零 `leave_deferred = false` 恢复正常领奖！）；同时若 `upd.is_archive == true` 且 `upd.seal_commitment_opt == Some([sealed_sectors, replica_super_root])`（`sealed_sectors ≥ 1`），写入 `0x07 || node_id -> [sealed_sectors, replica_super_root]`；若 `upd.is_archive == false`，或节点于阶段 2 被罚没、于阶段 6c 正式离册，必须同步删除 `0x07 || node_id`！
   - **6c · 极简纯底仓 4 席守卫与新质押节点落册（方案 A2 · 经 `Lemmarium.BondSeats` 形式化证明无条件满足 `Roster_after_phase6.len() ≥ 4`，零前缀冲突！）**：
     1. 汇总待移出集合 `cand_drops = sorted_dedup(dropped_nodes_ids ∪ {v | lease_until_block < h} ∪ {v | leave_deferred == true})`；
     2. 生产网下从 `active = Roster[h-1] \ slashed_phase2` 出发，按 `node_id` 升序逐个核验 `v ∈ cand_drops`：若 **`(active.len() - 1) + phase3_joined_nodes.len() < 4`**，则**保留 `v`** 并置 `0x01[v].leave_deferred = true`；否则正式从 `active` / `0x01` 移出，将 **`0x32[v]`（仅在岗底仓，保留 `0x33` 原叶到期自熟）** 原子迁入 `0x02 || v -> [v.reward_wallet, bond, h + params.blocks_per_epoch, v.auth_pubkey]` 并删 `0x32[v]`；
     3. **写入新质押节点**：将阶段 3 已完成原子质押与验签的 `phase3_joined_nodes` 全部写入 `0x01 || node_id`（`joined_block = h`, `lease_until_block = h + params.lease_expiry_blocks`, `leave_deferred = false`），得到最终 `Roster_after_phase6`（由于无同网段冲突剔除，只要 `|active| + |phase3_joined_nodes| ≥ 4`，最终花名册严格满足 `Roster_after_phase6.len() ≥ 4`！）。
   - **6d · Epoch 末尾块 LIP 全网零通信盲计票（纯底仓 + 24h 驻留，1 节点 1 票，`80%` 锁存）**：若 `(h + 1) % params.blocks_per_epoch == 0`，所有新老节点仅在本地内存扫描 `Roster_after_phase6` 中满足 `leave_deferred == false && (h + 1) - joined_block ≥ params.blocks_per_epoch` 的合格节点集合 `E_elig`（每台均已受可罚没经济底仓 + 24h 驻留双锚点约束，无需前缀去重，**零额外 P2P 通信**）：收集 `E_elig` 全部 `0x01.supported_features` 中**所有 `lip_id ≥ 1` 且尚不存在于 `0x04`** 的编号，按 `lip_id` 升序计数——凡满足 **`|E_elig| > 0 && yes(lip_id) × 10_000 ≥ params.feature_lockin_threshold_bps [8_000] × |E_elig|`** 者，新老节点统一写入 **`0x04 || u32_be(lip_id) -> [2 (LOCKED_IN), (h / params.blocks_per_epoch) + 1 + params.feature_grace_epochs]`**（未达标者不写任何叶；已存在 `0x04` 的编号永久幂等跳过；详见 `SPEC-04 §2.2` 三级运维早预警机制）。
   - **6.5 · 复审组庭与严格单调 `panel_epoch` 重抽（V1 `review_panel_size = 5`，入审当刻冻结参数）**：基于 `Roster_after_phase6` 与已知 `next_block_seed[h]`，按 `case_id` 升序遍历所有未决 `0x24` 案（筛选支持 `case.review_foundation` 且排除冻结 `excluded_nodes/wallets` 及 `leave_deferred == true` 节点后的合格在册质押节点数 `M_rev`），记 `P = params.review_panel_size`（V1 `= 5`）：
     - `status == 1 (PENDING_PANEL)` 且 `M_rev ≥ P`：若 `panel_height == 0`（首次组庭）置 `panel_epoch = 0, panel_height = h, status = 2 (IN_REVIEW)`；若 `panel_height > 0`（曾缺员回挂后重开）**强制递增 `panel_epoch += 1`**, `panel_height = h, status = 2 (IN_REVIEW)`！
     - `status == 2 (IN_REVIEW)` 且 `h ≥ panel_height + ProtocolParams::for_block(panel_height).panel_timeout_blocks`（V1 `30`）：若 `M_rev ≥ P` 则递增 `panel_epoch += 1, panel_height = h`；若 `M_rev < P` 则置 `status = 1 (PENDING_PANEL)` 且**保持当前 `panel_height (> 0)` 与 `panel_epoch` 不变**！
7. **阶段 7 · 归档分奖池去暂缓过滤、统一存储费结清与双通道 `u128` 调价（解决 `B10 / D10 / D11 / C12 / C16`）**：
   - **先过滤 `leave_deferred == true` 再判空与定档（彻底消除 `C12` 零分母与 2 QED 悬空增发！）**：从上块 `active_archives` 中剔除本块已不在 `Roster_after_phase6` 或 `is_archive == false` 的节点；对本块 `audit_slice`（非审计块为空）中的每个成员：若在 `passed_archive_nodes` 且仍在 `Roster_after_phase6` 且 `is_archive == true` 则保留/加入，否则移出；**最后剔除全部 `leave_deferred == true` 节点得到唯一可领奖归档集合 `final_active_archives`**（存入 `0x30.active_archives_sorted`，并写入阶段 6a 算出的 `next_audit_cursor`）：
     - 若 `final_active_archives.is_empty()`：**`100%` 的 `block_storage_fees_pool` 永久销毁**（计入 `burned[h]`），DA 津贴增发 **`0`**；
     - 若 `!final_active_archives.is_empty()`：销毁 `burn_storage = ceil(block_storage_fees_pool / 2)`，余量 `arch_storage = block_storage_fees_pool - burn_storage`；增发固定 DA 津贴 **`da_mint = params.archive_da_stipend_lemma`（V1 `1 QED = 1_000_000_000 lemma`，取消 `< 3` 台翻倍，平滑第 3 台归档加入收益曲线）**计入 `minted[h]`；调用 §6.3 **`recipients = select_archive_reward_recipients(final_active_archives, next_block_seed[h], h, params.archive_da_reward_sample_k)`**（`M ≤ K` 时全员按 `node_id` 升序均分、`M > K` 时经 VRF 平权抽 `K` 台封顶，单块 `0x33` 写操作恒定 `O(K)` 永不爆炸！），将 `da_mint + arch_storage` 按 `recipients` 顺序 `divmod` 均分（每台在册归档均具可罚没经济底仓 [创世 `25 QED`，LIP 可上调]，彻底杜绝单硬盘 0 质押多开白嫖 DA 津贴！），断言 `block_storage_fees_pool == 0`！
   - **通道 A 计算单价（唯一 `u128` 整数公式，采用阶段 6 结算后花名册）**：取 `effective_count = roster_after_phase6.len()`，令 **`C = max(60, floor(effective_count × 60 × params.nominal_lanes_per_node / params.committee_size_m))`**、`T = max(1, floor(C / 2))`、`U = ∑_{tx ∈ executed_tx_refs} tx.cu_declared`（含全部 4 类动作的成功与收费驳回含 `reject_kind = 6`）；记 `r = u128(current_base_rate)`、`MIN_BASE_RATE = 1_000_000`（`0.001 QED/CU`）、`MAX_BASE_RATE = 100_000_000_000`（`100 QED/CU`）：
     - `U > T`：`delta = min(floor(r / 10), max(1, floor(r × (U - T) / (T × 10))))`，`next_base_rate = min(MAX_BASE_RATE, r + delta)`；
     - `U < T`：`delta = min(floor(r / 20), max(1, floor(r × (T - U) / (T × 20))))`，`next_base_rate = max(MIN_BASE_RATE, r - delta)`；
     - `U == T`：`next_base_rate = r`。
   - **单边向上防爆棘轮 `ema_base_rate`（`1 Epoch` 低频整数更新，`α = 1/8`）**：累加本块生效基础单价 `sum_new = S[h-1].0x30.epoch_rate_sum + current_base_rate`、`cnt_new = S[h-1].0x30.epoch_rate_blocks + 1`：
     - 若 `h` **非** `Epoch` 末尾块（`(h + 1) % params.blocks_per_epoch != 0`）：保持 `next_ema_base_rate = S[h-1].0x30.ema_base_rate` 不变，写入 `epoch_rate_sum = sum_new`、`epoch_rate_blocks = cnt_new`；
     - 若 `h` **为** `Epoch` 末尾块（`(h + 1) % params.blocks_per_epoch == 0`）：算 `epoch_avg = floor(u128(sum_new) / u128(cnt_new))`，更新 **`next_ema_base_rate = max(MIN_BASE_RATE, floor((7 × u128(S[h-1].0x30.ema_base_rate) + epoch_avg) / 8)) as u64`**，并将 `epoch_rate_sum = 0`、`epoch_rate_blocks = 0` 归零（写入 `0x30` 并缓存于 `BlockHeader.next_ema_base_rate`）。
   - **通道 B 转账费（唯一 `u128` 整数公式 · 方案 A 笔数/字节双因子防 `ML-DSA-44` 首花低费撑满块，`transfer_mult_bps: u32 ∈ [10_000, 10_000_000]`，解决 `C16`）**：基础底价恒定 **`params.transfer_base_fee_lemma = 2_000_000 lemma (0.002 QED)`**，`T_tr = 1_024`（精准对应 `1,024` 笔 **或** `1,024 × 2,048 B = 2 MiB` = `4 MiB` 块主体 50% 目标！）；令 `U_tr_count` 为 `BlockBody.ledger_txs` 中的收费直通笔数（`QED_TRANSFER + NODE_BOND + GOAL_SPONSOR + GOAL_COMMIT`，不含 `0xF0` 与阶段 2 `filed_disputes`），`ledger_txs_paid_cbor_bytes = ∑_{tx ∈ paid} len(CanonicalCBOR(tx))` 为该批收费直通交易头的规范 CBOR 字节总和，定义等效拥堵量 **`U_tr_eff = max(U_tr_count, ceil(ledger_txs_paid_cbor_bytes / 2_048))`**（彻底堵死新钱包 `3.88 KiB` `ML-DSA-44` 首花转账仅用 ~1,000 笔即占满 `4 MiB` 块却低于 `1,024` 笔免涨价的漏洞！）；记 `m = u128(transfer_mult_bps)`：
     - `U_tr_eff > T_tr`：`excess = min(T_tr, U_tr_eff - T_tr)`，`delta = max(1_000, floor(m × excess / T_tr))`，`mult_next = min(10_000_000, m + delta)`（最小绝对增量 `+1,000 bps` [底倍率 `10,000` 时即 `+10%`]；无论由笔数达 `2,048` 还是字节达 `4 MiB` [`U_tr_eff ≈ 2,048`] 触发，单块最高增幅恒为 **`+100%`（精确 `2×`）**，全局封顶 `1,000×` [`10,000,000 bps` = `2 QED`]）；
     - `U_tr_eff ≤ T_tr`：`mult_next = max(10_000, floor(m × 3 / 4))`（平滑回落 `25%/块`）；
     - 下一块生效单价：`next_transfer_fee_lemma = floor(u128(params.transfer_base_fee_lemma) × mult_next / 10_000)`。
8. **阶段 8 · 计算 4 棵规范状态根、唯一资产守恒断言与 `next_block_seed`（解决 `B01`）**：
   - 显式更新累计流转指标：**`total_minted[h] = total_minted[h - 1] + minted[h]`**、**`total_burned[h] = total_burned[h - 1] + burned[h]`**；断言块级全系统守恒不变量（各项严格互斥只计一次：`0x31.balance + 0x21.escrow [含未结 PENDING_SUPERSEDE，不重复计 0x25.combined_escrow] + 0x32.bond + 0x02.bond + 0x33.unmatured + 0x23.deposit + 0x24.bond`）：**`Δ(total_assets) == minted[h] - burned[h]`** 及 `supply[h] == supply[h - 1] + minted[h] - burned[h]`；逐位核对 §6.4 定义的 4 棵 Merkle 根与块头派生缓存完全一致。

### 6.2 统一法定人数与动态在册质押池全递推表（从满血稳态递推至 0 节点，方案 A2）

记 `W_seats = Roster[H].len()`（冻结花名册在册有效质押节点总数），`P_duty = select_witnesses(Roster[H], block_seed[H], H + 1)[0..min(3, W)]`（交易头锚定快照 `H` 唯一推算的下一块值班打包人，绝不随实际收录块 `H+1..H+15` 漂移），`E_avail(exclude)` 为过滤 `foundation ∈ supported_foundations`、`reward_wallet != sender`（Devnet `W_seats == 1` 另有豁免）并剔除 `exclude` 后的合格 Checker 节点总数。令 `m_target = params.committee_size_m`（V1 = `3`，未来 LIP 可升至 `5`）、`k_target = params.committee_quorum_k`（V1 = `2`，未来 LIP 可升至 `3`）。

#### A. 生产网（`MAINNET | TESTNET` · V1 轻起步 `(3, 2)` 渐进形态阶梯，从满血稳态递减至 0 席全枚举）
| 档位 / 节点规模（递减枚举） | 见证人数 $W$ & 真 BFT 法定票数 $Q(W)$ | 打包人脱产策略（动态池唯一判据） | 快路径委员会 $(m, k)$ 与 `3→5→7` 扩池 | 运行与容灾工作模式 |
| :--- | :--- | :--- | :--- | :--- |
| **1. 满血稳态**<br>`W_seats ≥ 5` 且 `E_avail([P0,P1,P2]) ≥ m_target`<br>*(V1 `m=3` 典型 `N ≥ 6` 外部 / `N ≥ 7` 内部)* | **`W = 5, Q = 4`**<br>（真 `f = 1` BFT，交集 3；大网可 LIP 升 `7/5`、`10/7`） | **脱产 3 人 `[P0, P1, P2]`** | `m_base = 3, k = 2` (`CONFIRMED`)<br>扩池：`attempt 0/1/2 → 3 / 5 / 7`（上限 `E_avail`；LIP 升 `m=5` 自动为 `5/7/9`） | 正常高吞吐满血运行 |
| **2. 过渡稳态**<br>`W_seats ≥ 5`，排除 3 人 `< m_target` 但 `E_avail([P0]) ≥ m_target`<br>*(V1 典型 `N = 5` 或含同钱包自证排除)* | **`W = 5, Q = 4`** | **仅脱产 1 人 `P0`** | `m_base = 3, k = 2` (`CONFIRMED`)<br>扩池上限 `E_avail([P0])` | 仅主打包人脱产，确保满额验题席 |
| **3. 精简稳态**<br>`W_seats ≥ 5`，排除 `P0` `< m_target` 但 `E_avail([]) ≥ k_target` | **`W = 5, Q = 4`** | **脱产 0 人（全员兼职）** | `m_base = min(m_target, E_avail), k = 2` (`CONFIRMED`)<br>*(例 `E_avail=3→(3,2)`, `2→(2,2)`)* | 全员兼职死守 `k = 2` 防单点作恶底线 |
| **4. 创世最小真 BFT**<br>`W_seats == 4` 且 `E_avail([]) ∈ {2, 3, 4}`<br>*(创世 4 节点：外部 `E=4`、内部 `E=3`)* | **`W = 4, Q = 3`**<br>（真 `f = 1` BFT，交集 2） | **脱产 0 人（全员兼职）** | `m_base = min(3, E_avail), k = 2` (`CONFIRMED`)<br>*(外部 `(3,2)` 留 1 台空闲打包/并发，扩池 `3→4`；内部 `(3,2)` 仍容 1 慢机！)* | **激活阶段 6 保底 4 席守卫**（禁租约/退网踢至 `< 4`）；容 1 宕机照常出块 |
| **5. 链存活但单笔底座/排除后不足**<br>`W_seats ≥ 4`，但该笔 `E_avail([]) < k_target` (`< 2`) | 块共识 `W/Q` 正常推进 | — | **原子拒单（0 扣费、不上链）** | 绝不将生产网降级至 `k < 2` |
| **6. 跌破 4 席或在线 `< Q(W)`**<br>`W_seats ∈ {1, 2, 3}` 或在线原见证人 `< Q(W)` | **安全停等（停止出块）** | — | 拒绝新交易 | 锁定最后终局块 `H`；原见证人重启凑足 `≥ Q(W)` 自动对齐复产；永久损毁至仅剩 1~3 台则新机对齐幸存机 `H` 后以公开 `recovery.toml`（`≥ 4` 台互签 `0x60`）原地从 `H+1` 复活 |
| **7. 全网离线归零**<br>在线节点 `= 0` | **安全休眠（WAL 落盘）** | — | — | 重启时后起节点连先起节点自动按最高合法 `FinalityCert` 块 `H` 对齐，凑齐 `≥ Q(W)` 自动恢复出块（若永久缺失则转档位 6 社会恢复） |

#### B. `DEVNET` 渐进递减表（`network == 3` · 与生产网共用 100% 同一无前缀抽签路径，本地 `127.0.0.1` 即可跑满血 `W = 4/5`；若 `allow_single_node_bootstrap = false` 则 `< 4` 席与生产网一致安全停等，解决 `C04`）
| `DEVNET` 在册节点数 `W_seats`（开单机引导时） | 见证人数 $W$ & $Q(W)$ | 脱产 | 快路径委员会 $(m, k)$ 与自证/底座规则 |
| :--- | :--- | :--- | :--- |
| **`W_seats ≥ 4`** | **与生产网 100% 一致** | 与生产网一致 | 与生产网 100% 一致（V1 `k = 2 CONFIRMED`；`E_avail < 2` 原子拒单） |
| **`W_seats == 3`**（仅 Devnet 容灾） | `W = 3, Q = 2` | 0 | 强制禁自证；`E_avail ≥ 2 ⇒ m = min(3, E_avail), k = 2` (`PROVISIONAL`)；`E_avail < 2`（含底座不足）原子拒单 |
| **`W_seats == 2`**（双机联调） | `W = 2, Q = 2` | 0 | 强制排己；过滤底座与 `reward_wallet != sender` 后：`E_avail == 2 ⇒ (2, 2)`、`E_avail == 1 ⇒ (1, 1)`（均为 `PROVISIONAL`）；`E_avail == 0` 原子拒单 |
| **`W_seats == 1`**（单机开发） | `W = 1, Q = 1` | 0 | **仅 `W_seats == 1` 豁免排己允许自证**：过滤底座后 `E_avail_self == 1 ⇒ m = 1, k = 1` (`PROVISIONAL`)，不支持目标底座则原子拒单 |
| **`W_seats == 0`** | 无块 | — | 等待单机创世节点启动 |

> *(注：`PROVISIONAL` 仅为 Devnet `< 4` 席时的 RPC / UI 低冗余展示标签，便于识别低票数历史确认；一旦在 Devnet 块终局，其链上 `0x11` 状态字节与标准确认相同均为 `1 (CONFIRMED)`，可正常被后续交易引用，解决 `C04`。)*

### 6.3 确定性成员抽取精确算法（极简 1D 质押 VRF Top-K 抽签 · 方案 A2）
给定冻结快照 `Roster[H]` 与 `block_seed[H]`，因每个在册节点均由独立 `node_id` 锚定可罚没经济底仓（创世 `25 QED`，未来 LIP 平滑上调，拆分不变、零 IP 依赖），全协议彻底取消二分图最大匹配，统一采用 **5 行确定性 1D VRF 排序抽签 `select_vrf_top_k`**：
1. **通用 1D VRF 抽签函数 `select_vrf_top_k(candidates, seed_tag, seed_args, limit)`**：
   - 对每条合格候选节点 `v`（`node_id` 全花名册唯一）计算 `score(v) = SHA256(CanonicalCBOR([seed_tag, seed_args, v.node_id]))`；
   - 按严格全序 **`(tier_priority_asc, sub_tier_asc, score(v)_asc, v.node_id_asc)`** 排序（与底层容器输入顺序 100% 无关），直接截取前 **`min(limit, candidates.len())`** 项返回！
   - 经 `Lemmarium.BondSeats` 形式化证明：结果对候选集合的任意 `n!` 种排列严格不变、零贪心漏席、零 `node_id` 重复、天然支持同一高校校园网或本机 `127.0.0.1` 任意多台质押节点并网。
2. **本块见证人有序列表 `select_witnesses(Roster[h-1], block_seed[h-1], h)`（24h 封顶无状态软优先）**：
   - 无状态预热判定仅 1 行：**`is_warmed(v, h) ⇔ (h - v.joined_block) ≥ params.blocks_per_epoch`**（满 24h 即封顶平权，防闪电买币瞬间控块）；
   - `tier_priority = 0`（已预热满 24h，`sub_tier = 0`，纯靠不可预测的 `score(v)` 升序抽签），`tier_priority = 1`（未满 24h 冷启动兜底补齐，`sub_tier = v.joined_block` 升序，越早入册越先补位，平局再按 `score(v)`）；
   - 调用 `select_vrf_top_k(roster, "LMR_SEL_WITNESS_V1", [h, block_seed[h-1]], 5)`；生产网结果 `< 4` 停等、`== 4` 设 `W=4, Q=3`、`== 5` 设 `W=5, Q=4`；轮次 `r` 提议人恒为 `witnesses[r % W]`（仅对 `0..W` 取模，绝不对第 5 席越界取下标）。
3. **快路径委员会确定性扩池 `select_committee(Roster[H], block_seed[H], sender, seq_num, foundation, attempt)`（V1 `3 → 5 → 7`，未来 LIP 升至 `5 → 7 → 9` · 100% 平权无阶级，解决 `B03 / M04`）**：
   - 仅读签名头锚定的 `H` 快照：计算 `W_seats = Roster[H].len()` 与 `P_duty = select_witnesses(Roster[H], block_seed[H], H + 1)[0..min(3, W)]`；
   - 过滤 `foundation ∈ v.supported_foundations` 与 `v.reward_wallet != sender`（**仅 `DEVNET && allow_single_node_bootstrap && W_seats == 1`** 时豁免 `reward_wallet != sender`，解决 `C04`）；
   - **生产网 4 席全员兼职特例优先判定（`B03 / M04`）**：若 `W_seats ≤ 4`，**直接令 `paused = []`**（不排除 `P0`，确保创世 4 席外部交易保留完整 `3 主 + 1 候补 = 4` 席可扩池！）；仅当 `W_seats ≥ 5` 时再按 §6.2 动态池判据依次检验排除 `[P0,P1,P2]`、`[P0]`、`[]` 确定脱产集合 `paused`；
   - 对剩余合格候选池**100% 平权抽签（`tier_priority = 0, sub_tier = 0`，不设在网龄阶级；种子输入不含 `attempt`！）**一次性调用 `ranked = select_vrf_top_k(eligible, "LMR_SEL_COMM_V1", [block_seed[H], sender, seq_num, foundation], params.committee_size_m + 4)`（V1 上限 `7`，未来 LIP 升 `m = 5` 时上限 `9`）；
   - 令 `m_base = min(params.committee_size_m, ranked.len())`（生产网 `ranked.len() < params.committee_quorum_k` 原子拒单），对 `attempt ∈ {0, 1, 2}` 导出唯一合法签名池 **`ranked[0 .. min(ranked.len(), m_base + 2 × attempt)]`**（V1 稳态即为 **`3 → 5 → 7`**，所有首轮诚实快机 100% 留队复签零重复编译，离线凭 `(H, sender, seq_num, foundation, attempt)` 零额外证据 100% 重建！）。
4. **独立复审委员会 `select_reviewers(Roster[panel_height], block_seed[panel_height], case_id, panel_epoch, review_foundation, excluded_nodes, excluded_wallets)`（V1 `5` 人 `≥ 4/5`，未来 LIP 可升 `7` 人 `≥ 5/7` · 24h 软优先 + 底座过滤）**：
   - 从全体 `Roster[panel_height]` 中过滤 **`v.leave_deferred == false && review_foundation ∈ v.supported_foundations && v.node_id ∉ excluded_nodes && v.reward_wallet ∉ excluded_wallets`**（排除目标认证证书的实际签者 `outcome_cert.attestations` 及挑战者与共享钱包），复用与 `select_witnesses` 完全一致的 1 行软优先排序：**`tier_priority = 0`（`panel_height - joined_block ≥ params.blocks_per_epoch`，`sub_tier = 0`，纯 VRF `score` 升序）**、**`tier_priority = 1`（未满 24h 自动补齐，`sub_tier = joined_block` 升序，平局按 `score`）**，调用 `select_vrf_top_k(eligible, "LMR_SEL_REVIEW_V1", [block_seed[panel_height], case_id, panel_epoch], params.review_panel_size)`；仅当排除与底座过滤后合格活跃节点数 `M < params.review_panel_size` 时挂起为 `PENDING_PANEL` 等待后续满足席位的确定检查点重抽。
5. **归档 DA 块奖封顶 VRF 抽样 `select_archive_reward_recipients(final_active_archives, next_block_seed[h], h, K)`（`K = params.archive_da_reward_sample_k`，V1 默认 `16`，Track 2 LIP 可调 `1 ..= 1_024`）**：
   - **`final_active_archives.len() ≤ K` 直通快路径**：直接返回按 `node_id` 升序的全体 `final_active_archives`（创世 4 种子与前中期 `≤ 16` 台归档自动 100% 全员均分、零方差、零额外哈希）；
   - **`final_active_archives.len() > K` 封顶平权 VRF 抽样**：100% 平权（`tier_priority = 0, sub_tier = 0`）调用同一通用函数 `select_vrf_top_k(final_active_archives, "LMR_SEL_ARCH_REWARD_V1", [h, next_block_seed[h]], K)`，直接按 `(score(v), v.node_id)` 升序返回前 `K` 名中签归档节点供阶段 7 `divmod` 均分——单块状态树写入永远封顶 `O(K)`、每台归档长期期望收益严格等于 `(da_mint + arch_storage) / M`、`divmod` 的 `1 lemma` 尾差随 VRF 序无偏分布，且未来若社区体感方差略大可通过 Track 2 LIP 平滑调高 `K`（如 `32 / 64 / 128`）！

### 6.4 4 棵规范状态 Merkle 树逐叶编码模式（全规范家族唯一事实源 · `v1.0.0-rc.17` 后量子敏捷自包含 + 归档封存版）
所有 4 棵动态状态树均按 §0.5 第 3 项 **256-bit 路径压缩 Binary SMT / JMT** 求根（空树与空子树占位根恒为 **`EMPTY_TREE_ROOT = SHA256("LMR_EMPTY_TREE_V1")`**，路径 `key_hash = SHA256(key_bytes)` MSB-first，叶子哈希 `SHA256(0x00 || key_hash || SHA256(CanonicalCBOR(value_tuple)))`，内节点 `SHA256(0x01 || left || right)`）。**确定性必留/必删铁律（解决 `C01`）**：每个键前缀均规定唯一存在条件——满足删除条件时**必须整叶删除**、存在时**必须完整编码固定长度 Tuple 的全部字段**（严禁不同实现对默认叶自行选择“留或删”！）。

| 状态树 | 键前缀与复合键 `key_bytes` | 值 `value_tuple`（精确 CBOR 类型、枚举值与唯一必留/必删规则） |
| :--- | :--- | :--- |
| **`roster_merkle_root`** | `0x01 \|\| node_id`（在册节点）<br>`0x02 \|\| node_id`（退网锁仓）<br>`0x03 \|\| node_id`（永久吊销）<br>`0x04 \|\| u32_be(lip_id)`（治理状态）<br>`0x06 \|\| fact_hash`（已处理双签事实；`0x05` 已删除）<br>`0x07 \|\| node_id`（`rc17` 归档封存承诺） | `[auth_pubkey: AuthPubKey, seed_pubkey: SeedPubKey, reward_wallet: WalletId, is_archive: bool, joined_block: u64, lease_until_block: u64, kernel_stack: String, supported_foundations_sorted: Vec<String>, supported_features_sorted: Vec<u32>, leave_deferred: bool]`（**10 槽**，入册一次缓存 `ML-DSA-44 / Ed25519` 公钥，无 IP/前缀；离册即删）；<br>`[reward_wallet: WalletId, bond_lemma: Lemma, unlock_block: u64, auth_pubkey: AuthPubKey]`（**4 槽**：离册时仅从 `0x32` 原子迁入并删 `0x32`，保留 `auth_pubkey` 保障锁期内 `0x66` 双签举报离线自包含验签；`bond_lemma == 0` 或 `unlock_block <= h && !blocked` 退款/罚没即必删；存在期间禁止同 `node_id` 重注册）；<br>`[revoked_block: u64]`（首次吊销后永久必留且绝不覆写 `revoked_block`）；<br>`[status: u8 (2=LOCKED_IN \| 3=ACTIVE), activate_at_epoch: u64]`（**极简 2 态盲计票**：未达标不建叶、无 `SIGNALING / EXPIRED` 预写分裂风险；仅在 Epoch 末块过 `80%` 锁存时建叶 `[2, E_act]`，到 `E_act` 首块阶段 1 切 `[3, E_act]` 并永久必留 `E_act` 供检查点跨期回查）；<br>`[slashed_block: u64]`（双签事实幂等防重，`fact_hash = SHA256(CanonicalCBOR([witness_id, block_height, round, step]))`，永久必留）；<br>`[sealed_sectors: u64, replica_super_root: Hash32]`（**`rc17` 2 槽归档专属封存叶**：仅对已封存 `≥ 1` 个 `32 MiB` Sector 的在册归档节点写入，非归档/未封存不建叶，关闭归档、离册或罚没时必删；零创世状态根影响！） |
| **`stubs_merkle_root`** | `0x11 \|\| tx_cid`（确认编译产物）<br>`0x12 \|\| module_name_utf8`（模块名锁）<br>`0x13 \|\| decl_name_utf8`（声明名锁）<br>`0x14 \|\| tx_cid`（DA 达标高）<br>`0x15 \|\| tx_cid`（收费拒单索引） | 仅对确认通过的 `0x01 / 0x03 / 0x20 / 0x22` 建叶（全协议无 `0x16` 键）：`[tx_kind: u8, status: u8 (1=CONFIRMED \| 2=TAINTED \| 3=REVOKED_UNSOUND \| 4=HEALED), foundation: String, stub_cid_opt: Option<Hash32>, exported_decls_hash: Hash32, used_dep_cids_sorted: Vec<Hash32>, taint_reasons_sorted: Vec<Hash32>, active_patch_cid_opt: Option<Hash32>, orig_revoked: bool, sender: WalletId, cu_declared: u16, signers_sorted: Vec<NodeId>]`（**12 槽自包含永久必留**：`sender / signers_sorted` 均存 `32 B` 身份哈希零膨胀，固化 `sender / cu_declared / signers_sorted` 使 `0x02` 挑战立案、放款外审排重与 `distributeWinnerOnly` 100% 仅靠当前状态树自包含，零远古块/历史名册依赖！）；<br>`[owner_tx_cid: Hash32]`（仅 `0x01` 写入，永久必留）；<br>`[owner_tx_cid: Hash32]`（仅 `0x01` 写入，永久必留）；<br>`[da_confirmed_block: u64]`（仅存首次 DA 达标高度，未达标必不建叶，首次达标后永久必留）；<br>`[included_block: u64, reject_kind: u8 (0=REVOKED_FALSE_REJECT \| 1..=6), cu_declared: u16, signers_sorted: Vec<NodeId>]`（**4 槽自包含永久必留**：对 `executed_tx_refs` 中 `verdict_kind == 2 (REJECT)` 建叶；`FALSE_REJECT_PROOF` 实锤后将 `reject_kind` 永久置 `0` 防二次挑战与重放，绝不删叶，`executed_before(cid) ⇔ exists(0x11) ∨ exists(0x15)`） |
| **`goals_state_merkle_root`** | `0x21 \|\| goal_id_utf8`（目标主体）<br>`0x22 \|\| route_id`（拆题路线）<br>`0x23 \|\| commit_tx_cid`（活跃承诺）<br>`0x24 \|\| case_id`（争议案件）<br>`0x25 \|\| plan_id`（活跃未付方案） | `[parent_id_opt: Option<String>, foundation: String, statement_cid: Hash32, deps_lock: BTreeMap<String, Hash32>, status: u8 (1=OPEN \| 2=PENDING_SUPERSEDE \| 4=PROVED \| 5=REFUTED \| 6=REOPENED \| 7=SUPERSEDED; 码值 3 保留不用，阻断完全由 blocking_case_ids_sorted 正交表达 [解决 C04]), reopen_epoch: u32, escrow_lemma: Lemma, winning_route_opt: Option<Hash32>, closed_by_tx_opt: Option<Hash32>, blocking_case_ids_sorted: Vec<Hash32>, deferred_direct_closes_sorted: Vec<[u64, u32, Hash32, u8]>]`（永久必留，第 4 元固化 `goal_match ∈ {1=PROVED, 2=REFUTED}` 使检查点同步 100% 自包含）；<br>`[parent_id: String, bridge_tx_cid: Hash32, bridge_author: WalletId, bridge_weight_bps: Bps, subgoals: Vec<[String, Bps]>, status: u8 (1=ACTIVE \| 2=WON \| 3=DEAD \| 4=REFUTED_SUBGOAL), first_ready_block_opt: Option<u64>]`（7 槽永久必留，`route_id = SHA256(CanonicalCBOR(["LMR_ROUTE_V1", bridge_tx_cid]))`，解决 `C01 / C02`）；<br>`[goal_id: String, reopen_epoch: u32, sender: WalletId, commit_hash: Hash32, deposit_lemma: Lemma, committed_block: u64, block_ledger_index: u32, expires_block: u64, revealed_by_opt: Option<[u64, u32, Hash32, u8]>]`（到期没收或目标闭合/冻结清理时必删；已揭示待决跨期保留，第 4 元固化 `goal_match`）；<br>`[target_tx_cid: Hash32, case_nonce: u32, filed_block: u64, panel_height: u64, panel_epoch: u32, review_foundation: String, challenger: WalletId, payout_wallet: WalletId, at_risk_nodes_sorted: Vec<NodeId>, excluded_nodes_sorted: Vec<NodeId>, excluded_wallets_sorted: Vec<WalletId>, bond_lemma: Lemma, status: u8 (1=PENDING_PANEL \| 2=IN_REVIEW \| 3=UPHELD_LIE \| 4=UPHELD_BUG \| 5=DISMISSED)]`（13 槽永久留档，已移除 `trigger_kind` 与 `dossier_hash_opt`，结案置 `bond_lemma = 0`，`at_risk_nodes_sorted` 精确驱动罚没校验与 `0x02/0x33` 资金阻断）；<br>`[goal_id: String, reopen_epoch: u32, close_event_id: Hash32, closed_block: u64, delay_blocks: u64, unlock_block_opt: Option<u64>, combined_escrow_lemma: Lemma, core_tx_cids_sorted: Vec<Hash32>, roll_up_subgoals_sorted: Vec<String>, payout_tier: u8 (0=INSTANT \| 1=MEDIUM \| 2=FLAGSHIP)]`（**10 槽 · 仅代表活跃未付方案**：建单冻结 `payout_tier` 杜绝 LIP 调仓跨档错乱；兑付或撤销取消时必须整叶删除） |
| **`gas_state_merkle_root`** | `0x30`（经济与归档单例）<br>`0x31 \|\| wallet_id`（钱包余额、64 并发滑窗与首花公钥缓存）<br>`0x32 \|\| node_id`（在岗底仓）<br>`0x33 \|\| u64_be(mature_blk) \|\| node_id \|\| reward_wallet`（分桶未成熟收益） | `[base_rate: Lemma, ema_base_rate: Lemma, epoch_rate_sum: u64, epoch_rate_blocks: u32, transfer_mult_bps: u32, total_supply: Lemma, total_minted: Lemma, total_burned: Lemma, audit_cursor: u32, active_archives_sorted: Vec<NodeId>]`（10 槽永久必留；含 `1 Epoch` 向上防爆棘轮状态，已移除纯挂机滴灌计数器与 `0x34` 键）；<br>`[balance: Lemma, base_seq: u64, bitmap: u64, auth_pubkey_opt: Option<AuthPubKey>]`（**4 槽**：单一全账户 `u64` 滑窗第 `i = seq_num - base_seq - 1` 位 [`0..=63`] 置 `1` 表示已消费，统一覆盖全 10 类交易；`auth_pubkey_opt` 于首次花费写入缓存后永久不变，使后续交易可省略 `1,317 B` 公钥；**当且仅当 `[0, 0, 0, null]` 四字段全空时必须省略整叶，任一非零/非空时必留**）；<br>`[earned_bond_lemma: Lemma]`（为 `0` 或移入 `0x02` 时必须整叶删除；LIP 下调上限时差额平滑划入 `0x33`）；<br>`[amount_lemma: Lemma]`（73 B 键含 `32 B node_id + 32 B reward_wallet` 物理隔离跨任期/跨钱包防同桶碰撞，完整叶编码 `[bstr(key), bstr(CBOR([amount]))]` 仍精确为 **`78 + uint_bytes` = `79..=87 B`**；按 `mature_blk = ceil((h + D) / W_eff) × W_eff` [`W = 60`] 聚合，正常成熟延迟 `D .. D + W_eff - 1` [`1,440..1,499` 块]，`mature_blk <= h && !blocked` 兑付、归零或罚没时必须整叶删除，解决 `C10 / C05`！） |
