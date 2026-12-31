# `[SPEC-05]` Lemmarium 对外 JSON-RPC 2.0、实时订阅、全量目录包与客户端验真规范

> **版本**：`v1.0.0-rc.17`（规范家族分部 05 · `crates/lemmarium-node::{rpc,admin}`、`crates/lemmarium-cli`、AI Prover 本地目录同步器、`lemmascan` 与第三方钱包/SDK 唯一事实源）  
> **所属规范家族**：
> - 协议白皮书：[../docs/WHITEPAPER.md](../docs/WHITEPAPER.md)
> - 分部 01：[SPEC-01-PROTOCOL.md](SPEC-01-PROTOCOL.md)（线协议、Canonical CBOR、39 个类型标签、17 签名域、8 阶段状态机与 4 棵 JMT）
> - 分部 02：[SPEC-02-LEAN-VERIFIER.md](SPEC-02-LEAN-VERIFIER.md)（Lean 4.36.0 验证器、双档存根导出、题面匹配、纯证明补丁与沙盒）
> - 分部 03：[SPEC-03-SYNC-STORAGE-RPC.md](SPEC-03-SYNC-STORAGE-RPC.md)（P2P 传输流控、S2d 分发、Archive DA、冷热存储与共识快照同步）
> - 分部 04：[SPEC-04-OPS-GOVERNANCE.md](SPEC-04-OPS-GOVERNANCE.md)（经济参数表、LIP 无币治理、3-of-5 多签与创世/复活运维手册）
> - **分部 05（本文）**：`SPEC-05-RPC-AND-CLIENT.md`（极简 4 路由 / 10 公网方法 JSON-RPC 2.0、3 个 WebSocket 订阅、统一 `bundles` 静态分片、`GoalBundle / StubBundle` 零信任目录同步、轻客户端 JMT 验真与本地管理面物理隔离）
> - 配套向量：[spec-vectors/README.md](spec-vectors/README.md) · 形式化基准：[formal/README.md](formal/README.md) · 实证数据：[experiment.md](experiment.md)
>
> **承接审计条目**：完整承接原 `SPEC-03 §4.2` 与 `§5` 的 Wave-3 独立审计闭环（`H05 / H09 / H12 / C01 / L03 / L04 / L05 / N02 / N03 / N07 / B06 / §7.2 item 5`），并将对外 RPC 收口为极简、零冗余的 **4 路由 · 10 公网 JSON-RPC 2.0 方法 · 3 WS 订阅 · 7 本地管理方法**。

---

## 1. 架构边界与四条铁律

为了同时满足**非专业节点运维零配置负担**、**`curl` / 多语言脚本直观友好**、**抗百万级 AI Agent 集群查询打爆**以及**百万级引理与上万级开放题可发现性**，本规范强制实施以下四条边界铁律：

1. **CBOR 严格锁在 P2P 网络内部，对外 RPC 统一具名 JSON**：
   - Canonical CBOR 仅用于节点间 `/lemmarium/wire/1`、Gossip 帧、共识签名摘要与底层落盘；
   - 对外 HTTP / WebSocket RPC **全部采用人类可读的具名 JSON-RPC 2.0**（彻底废除旧版难读的位置数组 JSON 形态，且不再要求外部脚本构造 `application/cbor` HTTP 请求）；
   - 唯一使用二进制流的 HTTP 路由是明确标示的 `application/octet-stream` 大分片静态下载（`GET /bundles/{kind}/{height}/chunk/{index}`），避免 `1 MiB` 压缩块经 JSON Base64 产生 `+33%` 膨胀与内存峰值。
2. **公网节点 RPC 严禁承载搜索、多条件筛选、排序或派生索引表**：
   - 所有 11 个公网 JSON-RPC 2.0 方法均严格限制为 **`O(1)` 单主键 KV 点查**、**单笔无状态预检/广播**、**有界内存目录直出（`lmr_getPeers` ≤ 512）**或**严格字节与数量封顶的按块范围拉取**（`count ≤ 64 / 128`、`≤ 4 MiB` 软顶），且**全部只读方法严格本地直出、绝不向 P2P 网络发起 `0x72 / 0x74` 代理拉取（Never Proxy-Pull）**；
   - **共识节点绝不提供**全文搜索、Loogle 类型匹配、语义向量检索、Open Goal 赏金区间/叶子题/临门一脚排序或跨全表分页扫描，杜绝热门公共节点被 AI 集群轮询搜题打穿。
3. **节点只做权威水龙头，发现与索引彻底交由本地目录或独立索引器（八仙过海）**：
   - 所有全节点均常驻压缩后的全量活跃 `Stub.lean`（百万条仅 `~250–400 MB`）与全部开放题面（万题仅 `~2–5 MB`）；
   - 玩家、AI 证明集群、LemmaScan 与数学研究门户均通过统一流水线：**冷启动一次性拉取 `goals` / `stubs`（可选 `state`）最新检查点分片包** → **以 `lmr_getBlocks(detail = "results", count = 64)` 秒级补齐日内少量增量块** → **后台常驻 `WS lmr_subscribeHeaders` 每 60 秒合并 1 块 `StateDelta`**，在本机或独立读库上自由运行任意检索与挑题算法。
4. **发现层可完全不可信，验真层永远 100% 零信任**：
   - 任何第三方镜像、门户或搜索站都可以分发 `state / goals / stubs` 分片包与搜索候选列表；
   - 客户端始终凭借自己验证过 `Q(W)` `FinalityCert` 签名的 `BlockHeader[h]`，本地重算 256-bit JMT 根（`goals_state_merkle_root` / `stubs_merkle_root`）、`0x11.stub_cid_opt` 与 `0x21.statement_cid`，或通过 `lmr_getStub` 的单路径 `SmtProof` 完成零信任密码学验真。

---

## 2. 公网入口路由、严格 JSON 编码与统一错误契约

### 2.1 公网监听端口（`--rpc-listen`）的 4 个极简路由

节点部署方无需配置复杂 CDN 缓存规则或 URL 重写，直接暴露单端口（或无脑单条 `proxy_pass`）即可安全上线：

| HTTP 路由 | Content-Type / 协议 | 职责与限制 |
| :--- | :--- | :--- |
| **`POST /`** | `application/json`（JSON-RPC 2.0） | 承载 §3 全部 **11 个**业务方法；支持单对象请求与批量数组 Batch（**单批硬顶 `1 ..= 20` 条**，单条请求体硬顶 `256 KiB`，Batch 整包硬顶 `1 MiB`）；天然绕过代理默认 GET 缓存 |
| **`GET /ws`** | WebSocket（同构 JSON-RPC 2.0 帧） | 承载 §3.5 的 **3 个**实时订阅方法与块头/交易状态推送通知；文本帧硬顶 `16 KiB` |
| **`GET /health`** | `application/json` | 极简存活探针（给 Docker / systemd / 负载均衡 `curl`），仅返 `{ ok, chain_halted, latest_height }`；正常返 `200 OK`，链停等（`< 4` 独立席或无活跃底座）返 `503 Service Unavailable` |
| **`GET /bundles/{kind}/{height}/chunk/{index}`** | `application/octet-stream` | 统一静态下载 `≤ 1 MiB` 冷启动分片，其中 `kind ∈ { "state", "goals", "stubs" }`（`state` 需开启 `--serve-snapshots`；`goals / stubs` 需开启 `--serve-catalog` 或 `--serve-snapshots`）。**节点仅按本地周期（如 `node.json` `bundles.interval_blocks = 360` 每 6 小时或每 1 Epoch `1,440` 块）滚动导出并保留最近 `1 ..= 2` 个检查点高度（不支持查询任意历史高度，未保留高度直返 `404`）**；URL 显式带精确 `{height}`（从清单读取）专门防止下载中途跨周期换代导致分片撕裂，并兼容 `--trusted-checkpoint <H_cp>:<sha256>` 精确锚定 |

> **安全红线**：`--rpc-listen` 端口严格**零管理写操作**，绝不挂载任何 `admin_*` 方法或配置变更路由（详见 §6）。

### 2.2 严格具名 JSON 编码铁律（取代旧版位置数组）

所有 JSON-RPC 2.0 请求与响应均强制遵守以下编码约定：
1. **具名对象参数**：所有方法的 `params` 必须是 JSON Object（`{ ... }`；无参方法允许 `{}` 或省略 `params`），**严禁使用位置数组 `params: [...]`**；
2. **`u64` / `Lemma` / `UnixSec` 一律编码为无前导零十进制字符串**（`"0"` 除外），彻底杜绝 JavaScript / IEEE-754 双精度浮点在 `> 2^53 - 1` 时的静默截断；小范围标量（`u8` / `u16` / `u32` 如 `version`、`alg_id`、`blob_index`、`cu_declared`、`count`）可使用 JSON 非负整数；
3. **所有定长与变长字节串一律编码为小写无 `0x` 前缀 hex 字符串**（含 `Hash32`、`WalletId`、`NodeId`、`leaf_key_hex`、`leaf_value_cbor_hex`）；
4. **密码学敏捷对象具名化**：`AuthPubKey`、`AuthSig`、`SeedPubKey`、`SeedReveal` 统一编码为具名对象 `{"alg_id": <u8>, "bytes_hex": "<hex_lower>"}`，与 `SPEC-01` CBOR `[alg_id, bytes]` 100% 确定性双射；
5. **带标签枚举（如 `TxPayloadHead`）具名内标化**：统一编码为 `{"type": "<snake_case_name>", ...named_fields}`（例如 `{"type": "qed_transfer", "to": "...", "amount": "1000000000", "memo": null}`），与 `SPEC-01` Canonical CBOR 100% 一一对应且直接可读；
6. **`Option<T>` 规范**：响应中始终显式输出字段（`None` 为 JSON `null`）；具名结构化交易头中同样显式填写 `null`；可选查询参数可省略或写 `null`；
7. **二进制大载荷（仅在 JSON 内嵌时）**：如 `envelope_b64`、`blobs_b64`，统一使用**标准带填充 Base64（RFC 4648 §4）**；
8. **严格解析防御**：服务端 JSON 解析器必须启用 **`deny_unknown_fields`**、**拒绝重复键**、**全局禁用浮点数**，并在还原为协议结构前执行完整字节长度与嵌套深度校验。

### 2.3 统一 JSON-RPC 2.0 错误信封与机器错误码

除传输层硬异常（如 HTTP 请求体超限 `413`、畸形非 JSON 报文、或静态分片路由的 `404/503`）外，`POST /` 与 `GET /ws` 的所有业务错误统一返回标准 JSON-RPC 2.0 `error` 信封，并在 `error.data` 内附带稳定机器码：

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32009,
    "message": "seq_num 42 is occupied by pending tx 3a9f... until block 115",
    "data": {
      "error_code": "SEQUENCE_CONFLICT",
      "retryable": false,
      "details": {
        "expected_seq": "43",
        "expires_at_block": "116"
      }
    }
  }
}
```

| JSON-RPC `code` | 机器码 `data.error_code` | 默认 `retryable` | 触发语义与对应静态路由 HTTP 码 |
| :---: | :--- | :---: | :--- |
| `-32700` | `PARSE_ERROR` | `false` | 非法 JSON、重复键或含浮点数 |
| `-32600` | `INVALID_REQUEST` | `false` | 非 JSON-RPC 2.0 格式、位置数组 `params` 或 Batch 超 `20` 条 |
| `-32601` | `METHOD_NOT_FOUND` | `false` | 未知方法名（或在公网端口调用了 `admin_*`） |
| `-32602` | `INVALID_PARAMS` | `false` | 未知字段、参数类型/范围越界、非法 hex/Base64、`u64` 含前导零、三选一主键冲突 |
| `-32603` | `INTERNAL_ERROR` | `true` | 节点内部 I/O 或意外故障 |
| `-32001` | `BAD_TX_OR_SOURCE` | `false` | 签名非法、未按 `SPEC-02 §1` 规范化、静态逃逸、缺依赖、非法 `U_*` 前缀格式（`400`） |
| `-32002` | `INSUFFICIENT_FUNDS` | `false` | 钱包液态余额不足以覆盖费用/赏金/质押（`402`） |
| `-32003` | `FORBIDDEN_NAMESPACE` | `false` | 抢注他人专属 `U_<hex16>.*` 模块或声明前缀，或在主网提交 `0xF0`（`403`） |
| `-32004` | `NOT_FOUND` | `false` | 区块高度、交易、目标、存根、源码或未保留的检查点分片不存在（`404`） |
| `-32009` | `SEQUENCE_CONFLICT` | `false` | 未越窗同 `(network, genesis_hash, sender, seq_num)` 不同 `tx_cid` 占位冲突，或序号已消费（`409`） |
| `-32010` | `STATE_CONFLICT` | `false` | 全局 `0x12 / 0x13` 模块/声明名锁冲突、重复 `0x23` 承诺或目标状态不允许该操作（`409`） |
| `-32013` | `PAYLOAD_TOO_LARGE` | `false` | 按角色分档超限（见 §3.2 细则，`413`） |
| `-32014` | `RATE_LIMITED` | `true` | 超钱包本地并发窗 $W(w)$、超 64 槽序号窗、超 IP 限流或单连接 WS 订阅超限（`429`） |
| `-32015` | `CHAIN_HALTED` | `true` | 全网安全停等（`< 4` 独立席或无活跃底座，`503`） |
| `-32016` | `FEATURE_DISABLED` | `false` | 节点未开启 `--serve-snapshots` / `--serve-catalog`（`404 / 503`） |

### 2.4 本地诊断 `stderr_preview` 脱敏规范（解决 `§7.2 item 5` & `H12`）
- `stderr_preview: Option<String>` 仅作为本地预检与 RPC 辅助诊断字段，**严禁进入共识 `TxExecutionRecord` 或影响 `VerdictHash`**；
- 硬上限 **`≤ 2,048 B`** UTF-8（按字符边界安全截断），服务端强制剥离全部 ANSI 转义码与控制字符，并将宿主机绝对路径前缀统一清洗为虚拟路径 `/work/`；
- CLI 终端、WebUI 与第三方门户渲染时必须将其视为**纯不可信文本**转义输出（防终端转义注入与 XSS）。

---

## 3. 公网 11 个 JSON-RPC 2.0 方法与 3 个 WebSocket 订阅完整规范

### 3.1 节点状态、告警、在网目录与发单上下文（2 个方法）

| 方法名 | 复杂度 | `params` 对象 | 返回 `result` 分组结构 |
| :--- | :---: | :--- | :--- |
| **`lmr_getStatus`** | `O(1)` | `{}` | 1 次调用拿全节点健康、链头上下文、费率与未知 LIP 预警（约 `600 B` JSON）：<br>• `node`: `{ ok, chain_halted, is_archive, serve_snapshots, serve_catalog, connected_peers, supported_foundations }`；<br>• `chain`: `{ network, genesis_hash, chain_context_hash, latest_height, latest_header_hash, recommended_block_ref, tx_inclusion_window_blocks, active_roster_count, active_archive_count, enabled_sig_algs, active_foundations }`；<br>• `fees`: `{ base_rate, ema_base_rate, transfer_fee }`；<br>• `unknown_lip_alerts`: 遵循 `SPEC-04 §2.2` 三级渐进预警：`Vec<{ lip_id, stage: "ADVISORY" \| "LOCKED_IN" \| "UPGRADE_REQUIRED", support_bps, activate_at_epoch_opt, blocks_remaining_opt }>`（未知 LIP 达 `≥ 25%` 挂 `ADVISORY` 黄灯，`≥ 80%` 锁存挂 `LOCKED_IN` 红灯 72h 倒计时） |
| **`lmr_getPeers`** | 有界 `O(N)`（`≤ 512`） | `{ roster_only?, limit? }` | 本地直出已知在网/目录节点最小只读视图（默认 `limit = 256`，硬顶 `512`；按质押花名册优先、在线优先、最近观测优先排序防 Sybil 刷屏），**严禁暴露直连 IP、`EndpointId` 或 RTT**：<br>• `peers`: `Vec<{ node_id, role: "archive" \| "validator" \| "observer", software_version: string \| null, connected: bool, last_seen_unix_ms: u64_str }>`（其中 `software_version` 仅取自通过 `SignedEndpointRecord::verify` 签名校验的 `PeerDirectory` 记录） |

### 3.2 交易预检、提交与生命周期查询（3 个方法）

| 方法名 | 复杂度 | `params` 对象 | 行为与返回契约 |
| :--- | :---: | :--- | :--- |
| **`lmr_preflightTx`** | `O(1)` | `{ envelope_b64 }` **或** `{ header, blobs_utf8? / blobs_b64? }` | 免广播无副作用预检（允许免签草稿或已签完整包）：依次执行 10ms `CanonicalSource` 规范化核对、静态逃逸扫描、角色体积校验、余额与 64 槽滑窗检查、`0x12 / 0x13` 名锁冲突检查；返回 `{ ok, estimated_fee_lemma, tx_cid_opt, warnings, error_opt, stderr_preview }` |
| **`lmr_sendTx`** | `O(1)` | `{ envelope_b64 }` **或** `{ header, blobs_b64 }` | 提交已签名 `TxEnvelope`（由客户端本地对 `CanonicalCBOR(TxHeader)` 离线签名）；校验通过后按交易类型分流至 `0x64`（直通账本）或 `0x50` 委员会 + `0x77` 归档 DA，返回 `{ tx_cid, status: "QUEUED_RPC" \| "ALREADY_KNOWN" }` |
| **`lmr_getTx`** | `O(1)` | `{ tx_cid }` | 返回固定字段对象：`{ tx_cid, status, included_block, da_confirmed, da_confirmed_block, execution_record_opt, stderr_preview }`；`status` 取值严格限定为 `QUEUED_RPC \| IN_COMMITTEE \| PRECONFIRMED \| FINALIZED \| REJECTED_UNINCLUDED \| REJECTED \| REJECTED_REVOKED \| SUPERSEDED \| EXPIRED \| REVOKED \| TAINTED \| HEALED`（字段非空约束严格对齐 §5 轻客户端口径） |

**`lmr_sendTx` / `lmr_preflightTx` 两项强约束（承接 `N07`）**：
1. **序号幂等与越窗自动释放**：按 `(network, genesis_hash, sender, seq_num)` 去重——同 `tx_cid` 重复投递幂等返成功；在下一候选块仍可能收录旧头期间（`local_head + 1 ≤ old.block_ref + params.tx_inclusion_window_blocks`）收到同键不同 `tx_cid` 返 `-32009 SEQUENCE_CONFLICT`；**一旦 `local_head + 1 > old.block_ref + params.tx_inclusion_window_blocks`（旧头已确定无法入块），RPC 立即释放该本地序号占位与并发预占额，允许钱包同号重签新头立即受理**（已上链消费序号仍按 `0x31` 64 槽位图校验，节点重启后以未越窗在途池重算）。
2. **按角色分档体积门控（`-32013 PAYLOAD_TOO_LARGE`）**：HTTP 单笔请求体 `≤ 256 KiB`（兼容 Base64 膨胀与 `0x22` 组合附件）；还原后严格校验：`TxHeader ≤ 16 KiB`、`TxEnvelope ≤ 128 KiB`、单件 `role 1/3/5/6 ≤ 64 KiB` 压缩 / `256 KiB` 解压、`0x20 role 2 ≤ 8 / 32 KiB`、`0x22` 子题集合合计 `≤ 32 KiB` 压缩 / `128 KiB` 解压（因此合法 `0x22` 桥+子题合计最高可达 **`96 KiB` 压缩 / `384 KiB` 解压**，加 `≤ 16 KiB` 头稳落 `128 KiB` `TxEnvelope` 内，**绝不按单件 64/256 误拒**）。

### 3.3 链状态 `O(1)` 单主键点查（4 个方法）

| 方法名 | 复杂度 | `params` 对象 | 返回 `result` 关键字段 |
| :--- | :---: | :--- | :--- |
| **`lmr_getAccount`** | `O(1)` | `{ wallet }` | `{ wallet, balance_lemma, base_seq, seq_bitmap_u64, pubkey_cached, auth_pubkey_opt, recommended_window_w, pending_seqs }`（供 CLI 分配 64 并发槽位，并判断是否可省略 `sender_pubkey_opt` 省 `1,317 B`） |
| **`lmr_getGoal`** | `O(1)` | `{ goal_id }` | 精确点查单个 Goal（天然支持含 `/`, `%`, 空格、Unicode 的原始 UTF-8 `goal_id`，彻底免除 URL 转义歧义）：返回 `{ goal_id, goal_leaf, statement_utf8_opt, routes, active_commits, blocking_cases, payout_plans }` |
| **`lmr_getStub`** | `O(1)` | `{ tx_cid \| module_name \| decl_fqn, include_stub?, include_proof? }` | 三选一精确主键点查（同时统一原 `0x12 / 0x13` 命名锁反查与 `0x11` 存根验真！默认 `include_stub = true, include_proof = true`；仅做轻量 `~80 B` 撞名检测时传 `include_stub: false, include_proof: false`）：返回 `{ found, tx_cid_opt, at_height, state_status, stub_leaf_opt, stub_lean_utf8_opt, active_patch_cid_opt, patch_stub_leaf_opt, da_confirmed_block_opt, smt_proof_opt, patch_smt_proof_opt, da_smt_proof_opt, reject_smt_proof_opt, lock_smt_proof_opt, preconfirm_record_opt }` |
| **`lmr_getSource`** | `O(1)` | `{ tx_cid, blob_index }` | 纯本地读取归档或热缓存中的完整 Lean 源码附件（**严禁向 P2P 网络代拉 `0x72`**）：命中返 `{ tx_cid, blob_index, content_role, raw_bytes, chunk_root, source_utf8, evicted: false }`；热节点已淘汰正文时显式返 `{ ..., source_utf8: null, evicted: true }`；完全无此索引返 `-32004 NOT_FOUND`。公网公共 RPC 与 `lemmascan` 索引服务端上游建议仅挂接 `is_archive == true` 的 Archive DA 节点 |

### 3.4 统一区块读取与冷启动分片包清单（2 个方法）

| 方法名 | 复杂度 | `params` 对象 | 返回 `result` 与边界约束 |
| :--- | :---: | :--- | :--- |
| **`lmr_getBlocks`** | `O(k)` 有界范围 | `{ from_height, count?, detail? }` | 仿 Solana `detail` 分档统一全部区块读取（`from_height` 为十进制 `u64` 串或 `"latest"` [取 `"latest"` 时强制 `count = 1`]；默认 `count = 1, detail = "headers"`；纯本地只读，绝不触发 `0x74` 回源拉块）：<br>• **`"headers"`**（`1 ≤ count ≤ 128`）：每块仅返 `{ height, header_hash, header, finality_cert }`（`~10–13 KiB/块`），轻客户端/手机钱包跟头专用；<br>• **`"body"`**（`1 ≤ count ≤ 64`，总响应 `≤ 4 MiB` 软顶，首块保底放行至 `16 MiB`）：每块返原始共识终局块 `{ height, header_hash, header, body, finality_cert }`；<br>• **`"results"`**（`1 ≤ count ≤ 64`，总响应 `≤ 4 MiB` 软顶，首块保底放行至 `16 MiB`）：**玩家本地目录、AI 集群、LemmaScan 与门户的统一单遍零信任热同步档**——每块返 `{ height, header_hash, header, finality_cert, executed_records, state_deltas }`，含轻量头证（一遍完成 `FinalityCert` 验签）、本块全部 `TxExecutionRecord`（含解压后的 `stub_lean_utf8_opt` 与新 `goal_statements_utf8`）以及 4 棵状态树精确叶子增量（`tree0_roster_changes`、`tree1_stub_and_name_changes`、`tree2_goal_changes` [含每 1 lemma 奖池加注、`0x22` 路线、`0x23` 承诺锁、`0x24` 阻塞与 `0x25` 待付计划]、`tree3_gas_singleton_opt`），不附带冗余 `BlockBody`；<br>• **`"full"`**（`1 ≤ count ≤ 64`，总响应 `≤ 4 MiB` 软顶，首块保底放行至 `16 MiB`）：合并返 `header + finality_cert + body + executed_records + state_deltas`，供区块浏览器单块详情页 1 次取全。<br>所有模式统一返回 `{ blocks: [...], next_height_opt }` |
| **`lmr_getBundleManifest`** | `O(1)` | `{ kind, height? }` | 统一获取三大冷启动分片包清单（`kind ∈ { "state", "goals", "stubs" }`；`height` 默认 `"latest"`，亦可传已保留检查点的精确 `u64` 串）：返回对应 `StateSnapshotManifest` / `GoalBundleManifest` / `StubBundleManifest` JSON + `manifest_sha256`（其中 `chunk_hashes.length` 即精确总片数，下标 `0 .. len - 1`）；分片统一经 `GET /bundles/{kind}/{manifest.height}/chunk/{index}` 下载 |

### 3.5 WebSocket 实时订阅（`GET /ws`，3 个控制方法）

客户端经 `GET /ws` 建立 WebSocket 连接后，发送标准 JSON-RPC 2.0 请求管理订阅，服务端以无 `id` 的标准 JSON-RPC 2.0 Notification（`method: "lmr_subscription"`）单向推送事件：

| 方法名 | `params` 对象 | 订阅语义与流控 |
| :--- | :--- | :--- |
| **`lmr_subscribeHeaders`** | `{ from_height? }` | 订阅新终局块头；返 `{ subscription_id }`。每出新块推送 `params: { subscription_id, event: "header", data: { height, header_hash, header, finality_cert } }`。断线重连时允许传最近小窗 `from_height`（最多回补 `≤ 64` 块，超窗报错提示改调 `lmr_getBlocks`） |
| **`lmr_subscribeTx`** | `{ tx_cid }` | 订阅单笔在途交易生命周期变化；推送 `params: { subscription_id, event: "tx_status", data: { tx_cid, status, included_block, da_confirmed } }`。一旦抵达终态（`FINALIZED / REJECTED / EXPIRED`）自动注销释放；**单条 WS 连接硬顶 `≤ 32` 个并发订阅**防滥用 |
| **`lmr_unsubscribe`** | `{ subscription_id }` | 立即取消指定订阅并返 `{ unsubscribed: true }` |

---

## 4. 全节点活跃 Stub 存储、`GoalBundle / StubBundle` 与本地目录热同步

### 4.1 全节点常驻全量活跃 `Stub.lean` 策略（对齐 `SPEC-03 §3.1`）
- **为何全节点常驻活跃 Stub**：剥离证明体后，单条 `Stub.lean` 经 Zstd 压缩仅 **`~200 – 400 B`**（`10 万` 条约 `25–40 MB`，`100 万` 条约 `250–400 MB`，远小于 `2.14 GB` Stripped Mathlib 底座）。所有全节点均在本地状态存储中常驻全部 **`status ∈ {CONFIRMED (1), HEALED (4)}`** 交易的压缩 `Stub.lean` 正文：
  1. **验证节点自给自足**：Checker 验证任何引用历史引理的新证明时，100% 本地即时拿到上游 `Stub.lean` 惰性编译 `.olean`，无需跨广域网向 Archive 拉老存根；
  2. **剪裁与防膨胀护栏**：`REVOKED (3)` 与已被 `active_patch_cid` 替换的旧根存根允许从热节点活跃存根库剪除（永久历史归档仍由 Archive 保留）；体积较大的 `.olean` 编译产物与近期证明源码仍严格受限于 `1.5 GiB` 热缓存 LRU 硬顶。

### 4.2 平行冷启动目录包 Schema、滚动检查点与零信任验真

为不拖慢新节点 10 秒共识冷启动，`goals` 与 `stubs` 包独立于 `state` 共识快照存在。开启 `--serve-catalog` / `--serve-snapshots` 的节点按本地周期（例如 `node.json` 默认 `bundles.interval_blocks = 360` 每 6 小时，或每 1 Epoch `1,440` 块）导出并**滚动保留最近 `1 ..= 2` 个检查点**（为正在下载前一份包的客户端提供完整宽限期，绝不撕裂）：

1. **全量题库包 `GoalBundle`（`kind = "goals"`，万题仅 `~2–5 MB`）**：
   ```text
   GoalBundleManifest = [
     version: u8 (= 1), network: Network, genesis_hash: Hash32,
     height: u64, block_header_hash: Hash32, goals_state_merkle_root: Hash32,
     goal_count: u64, open_goal_count: u64,
     chunk_size_bytes: u32 (1 ..= 1_048_576), total_payload_bytes: u64 (>= 1),
     chunk_hashes: Vec<Hash32>
   ]
   GoalBundlePayload (Zstd 压缩后分片) = CanonicalCBOR([
     tree2_leaves_sorted: Vec<[key_bytes, val_cbor_bytes]>, // 完整 Tree 2 (0x21..0x25) 严格升序叶
     open_goal_statements_sorted: Vec<[goal_id_utf8, statement_utf8_bytes]>
   ])
   ```
   - **客户端零信任验真**：逐片校验 `SHA256(chunk_i) == chunk_hashes[i]` → 解压 → 重算 **`JmtTree(tree2_leaves_sorted).root() == BlockHeader[height].goals_state_merkle_root`** → 对全部 `OPEN / REOPENED / PENDING_SUPERSEDE` 题核对 **`SHA256(statement) == 0x21.statement_cid`**。任何不可信镜像都无法偷偷隐藏一道题或篡改 1 lemma 奖池。

2. **全量活跃定理包 `StubBundle`（`kind = "stubs"`，十万条 `~25–40 MB`，百万条 `~250–400 MB`）**：
   ```text
   StubBundleManifest = [
     version: u8 (= 1), network: Network, genesis_hash: Hash32,
     height: u64, block_header_hash: Hash32, stubs_merkle_root: Hash32,
     active_stub_count: u64,
     chunk_size_bytes: u32 (1 ..= 1_048_576), total_payload_bytes: u64 (>= 1),
     chunk_hashes: Vec<Hash32>
   ]
   StubBundlePayload (Zstd 压缩后分片) = CanonicalCBOR([
     tree1_leaves_sorted: Vec<[key_bytes, val_cbor_bytes]>, // 完整 Tree 1 (0x11..0x15，含 0x12/0x13 全局名锁)
     active_stubs_sorted: Vec<[tx_cid, stub_lean_utf8_bytes]> // 严格按 tx_cid 升序，覆盖全部活跃非空 stub_cid_opt
   ])
   ```
   - **客户端零信任验真**：逐片校验 `chunk_hashes` → 解压 → 重算 **`JmtTree(tree1_leaves_sorted).root() == BlockHeader[height].stubs_merkle_root`** → 逐条校验 **`SHA256(stub_lean) == 0x11[tx_cid].stub_cid_opt`**！同时一次性拿到完整 `0x12 / 0x13` 命名锁集合，使本地 `lemmarium check` 支持 0ms 离线防撞名检查。

### 4.3 认真做题 / AI 集群 / LemmaScan 的标准本地热同步流水线

任何重度玩家、AI Prover 矿场、LemmaScan 或数学研究门户均按以下 5 项清单与三步流水线运行：
1. **一次性冷启动（跳至最新检查点 `H_cp`）**：
   - 安装只读编译底座（`Lean 4.36.0` + 对应代 `Stripped Mathlib` `2.14 GB` + `lemmarium-harness`）；
   - 拉取并校验可信检查点 `BlockHeader[H_cp]` + 当前 `Roster`（Tree 0，用于零信任自验后续所有 `FinalityCert`）；
   - 调 `lmr_getBundleManifest({ kind: "goals" })` 与 `lmr_getBundleManifest({ kind: "stubs" })`，按返回的精确 `{height}` 并发拉取 `GET /bundles/{kind}/{height}/chunk/{0..len-1}` 并本地重算 JMT 根验真；
   - 查询一次 `lmr_getStatus` 与自己钱包 `lmr_getAccount`（无需拉取他人 `0x31..0x33` 账本或 Archive 完整证明过程源码）。
2. **秒级日内追平（`H_cp + 1 .. H_tip`）**：
   - 循环调用 `lmr_getBlocks({ from_height: cur + 1, count: 64, detail: "results" })`（若检查点每 6 小时导出一次，最多仅需 `≤ 6` 次请求 `< 0.5 s`；就算按 1 Epoch 24 小时也仅需 `≤ 23` 次请求 `~1–2 s`），一遍完成 `FinalityCert` 验签并应用全部日内 `executed_records` 与 4 棵树 `state_deltas`！
3. **后台常驻增量热更新**：
   - 建立 `GET /ws` 订阅 `lmr_subscribeHeaders`；
   - 每 60 秒收到新终局高度 `h`：验证新 `FinalityCert` 后调 1 次 `lmr_getBlocks({ from_height: h, count: 1, detail: "results" })`，原子 `upsert / delete` 进本地库——实时同步每 1 lemma 奖池加注、新拆子题、新 `0x23` 承诺锁、新通过 `Stub.lean` 与撤销/污染/打补丁事件；
   - 上层 AI Agent、Loogle 前缀树、向量 RAG、叶子题/临门一脚排程器、网页门户全部直连本地库或自建读集群，**彻底实现零限流、零中心化、公网 RPC 零搜题压力**。

---

## 5. 轻客户端 Stub 新鲜度、256-bit JMT 证明与状态优先级（承接 `SPEC-03 §4.2`）

`lemmarium-cli` 调用 `lmr_getStub` 时，**仅凭旧 `0x80` 委员会签名绝不足以证明该 Stub 当前未撤销、未污染、未被补丁替换**。轻客户端从可信检查点起仅跟踪连续定长 **`BlockHeader`（`433–457 B`）+ `FinalityCert`**（经 `lmr_getBlocks(detail = "headers")` 或 `WS lmr_subscribeHeaders`，流量直降 `10,000×`，记最新可信链头高度为 **`H_tip`**，与单笔交易锚定快照高度 **`H_ref = tx_header.block_ref`** 严格区分）：

- **新鲜度判定规则（解决 `N02`）**：若可联系独立第二对端/公共锚且本地 `H_tip` 落后 `> 10` 块，或本地时钟满足 `now - BlockHeader[H_tip].timestamp_utc > 10 × block_duration_sec`，则告警 `STALE_HEADER`；若处于离线或单一未知 RPC 且无独立高度参照，CLI 必须显式标示 `Verified as of Block #H_tip (freshness unconfirmed)`，绝不伪称最新。
- **单路径 256-bit Binary JMT 证明结构**：`SmtProof = { leaf_opt: Option<{ key_hash, value_hash }>, siblings_top_down: Vec<Hash32> }`（`depth = siblings_top_down.len() ≤ 256`，按 `SPEC-01 §0.5` MSB-first 路径位从 `depth - 1` 折叠至 `0` 重算 `stubs_merkle_root`）。
- **严格状态优先级（解决 `N02` 重合歧义）**：
  `REVOKED`（`0x11.status == 3`） **`>`** `TAINTED`（`0x11.status == 2` 或 `taint_reasons_sorted != []`） **`>`** `HEALED`（`0x11.status == 4` 且 `taint_reasons_sorted == []`） **`>`** `FINALIZED`（`0x11.status == 1` 且 `taint_reasons_sorted == []`；注：`0x20 / 0x22` 的 `stub_cid_opt == null`，正常返 `FINALIZED` 且 `stub_lean = null`） **`>`** `PRECONFIRMED`（未入块） **`>`** `UNKNOWN`。
- **极简 2 分支 `UNKNOWN` 不存在证明**：令 `target_kh = SHA256(target_key)`，核对以下任一分支并折叠至 `stubs_merkle_root` 即可确认键不存在：
  1. **空槽 / 空树分支**：`leaf_opt == null`，以 `EMPTY_TREE_ROOT = SHA256("LMR_EMPTY_TREE_V1")` 为起点折叠至根相等；
  2. **路径压缩异键叶分支**：`leaf_opt == { other_kh, other_vh }`，断言 `other_kh != target_kh` 且两者前 `depth` 个 MSB 路径位完全一致，以 `SHA256(0x00 || other_kh || other_vh)` 折叠至根相等。
- **按交易种类与补丁分支核验（解决 `C01 / L03 / N02 / B06`）**：
  1. **`PRECONFIRMED`**：按交易锚定快照 **`Roster[H_ref]` 与 `block_seed[H_ref]`** 调用 `required_votes` 校验 `0x80` 委员会签名，CLI 显式标示“快路径预确认，尚未入块”；
  2. **`FINALIZED / HEALED`**：校验 `0x11 || orig_cid` 包含证明后，按 `0x11.tx_kind` 分支：
     - `tx_kind ∈ {0x20, 0x22}`：断言 `stub_cid_opt == null && active_patch_cid_opt == null && stub_lean_utf8_opt == null`；
     - `tx_kind ∈ {0x01, 0x03}` 且 `active_patch_cid_opt == null`：断言 `0x11[orig_cid].stub_cid_opt == Some(SHA256(stub_lean_utf8))`；
     - `tx_kind == 0x01` 且 `active_patch_cid_opt == Some(patch_cid)`：原根 `0x11[orig_cid].stub_cid_opt` 保持不变，轻客户端**再沿 `patch_smt_proof_opt` 校验 `0x11 || patch_cid`**，确认补丁叶 `status == 1`、`taint_reasons_sorted == []`、`patch.exported_decls_hash == orig.exported_decls_hash` 且 **`0x11[patch_cid].stub_cid_opt == Some(SHA256(stub_lean_utf8))`**；
     - 可选按 `da_smt_proof_opt` 校验 `0x14 || active_cid` 确认归档 DA 达标高度（`0x14` 严格仅表 DA 达标高度，绝不作补丁指针）；
  3. **已入块确定性驳回（`0x15`）**：经 `lmr_getTx` 返回 `status = REJECTED`（若经 `FALSE_REJECT_PROOF` 撤销平反则返 `REJECTED_REVOKED` 且 `reject_kind = 0`）、`included_block` 及 `TxExecutionRecord`。

---

## 6. 公网 RPC 与本地管理面物理隔离（承接 `SPEC-03 §5.4` · 解决 `H12 / L04`）

1. **公网 RPC 严格零管理写操作**：`--rpc-listen` 仅挂载 §2–§3 的 4 条公网路由与 10 + 3 个方法，**绝不挂载任何 `admin_*` 方法**；
2. **独立本地管理面（`--admin-listen`，默认强制 `127.0.0.1:<port>`）**：
   - 严禁默认绑定 `0.0.0.0`；
   - 所有请求强制执行三重鉴权与防攻击校验：
     1. **`Host` 头白名单**：仅允许 `127.0.0.1` / `localhost` / `[::1]`（防 DNS Rebinding）；
     2. **跨站校验**：对浏览器来源校验 `Origin` / `Sec-Fetch-Site: same-origin`（防 CSRF）；
     3. **重启轮换 256-bit `Bearer` 令牌**：每次节点启动生成新随机令牌并**仅写入受限本地文件 `<data_dir>/webui.token`**（POSIX 目录 `0700` / 文件 `0600`，Windows 设当前用户独占 DACL；**严禁向终端标准输出或任何日志打印明文令牌**）；
3. **独立 Prometheus 指标监听面（`--metrics-listen`，默认关闭，建议绑定 `127.0.0.1:31418`）**：
   - 与公网 `--rpc-listen` 和本地 `--admin-listen` 物理隔离，仅暴露只读 `GET /metrics`（OpenMetrics / Prometheus text `0.0.4`，含按花名册节点聚合的提示性软件版本分布 `lemmarium_p2p_peer_version_nodes{version="..."}`）与 `GET /health`，不改变公网 RPC 的 4 路由契约；
   - 公开浏览器查询由独立进程 **`lemmascan`** 挂载于本地 Archive DA `--rpc-listen` 之上对外提供 `/api/v1/*`，共识节点零索引/搜索负担。
   - 标准本地管理 JSON-RPC 2.0 方法（共 **7** 个）：
     - `admin_getNodeInfo`（本机 `NodeId`、`iroh::EndpointId`、花名册/租约/底仓与退网锁仓状态、磁盘/缓存水位、Archive 段与已保留 Bundle 检查点列表）
     - `admin_getPeers`（已连接对端 RTT、地区档、握手/分片健康度，以及经 `/lemmarium/peerdir/1` 签名宣告的提示性软件版本 `software_version_opt` 与花名册版本聚合 `roster_peer_versions`）
     - `admin_exportBundle({ kind: "state" | "goals" | "stubs" })`（手动触发按当前链头导出指定分片包）
     - `admin_sealSectors({})`（触发单副本 `pack_*.sealed` DRG+Sloth-256 扇区封装与 `tail_<gen>.zst` 回收，对应 `1.0.0-rc.17` 归档引擎）
     - `admin_signNodeRegister({ funder_wallet, reward_wallet, is_archive?, kernel_stack?, supported_foundations?, supported_features? })`（由本机节点私钥与 BLS 密钥离线签发 `0x11 NODE_BOND` 所需 `NodeRegisterSpec` 公开注册凭证，实现 `L04` 热节点密钥不出机、冷钱包独立出资并网）
     - `admin_nodeLeave({})`（由本机节点签发并广播 `0x31 NODE_LEAVE` 优雅退网请求并置位 `local_leave_intended`）
     - `admin_nodeHeartbeat({ is_archive? })`（由本机节点签发并广播 `0x32 NODE_HEARTBEAT`，支持在线切换归档开关、主动续租或撤销 `leave_deferred` 退出意向）
3. **热节点密钥权限与完整可罚资产风险边界（解决 `L04`）**：`lemmarium-node` 配置文件中仅含 32 字节 `reward_wallet` 地址哈希（`WalletId`），不含任何钱包私钥；节点 `node_id` 与 `seed_pubkey` 密钥目录设 POSIX `0700`（文件 `0600`，Windows 当前用户独占 DACL）；若单机私钥泄露作恶，可罚没资产完整上限仅为该单 `node_id` 名下的 `0x32` 在岗底仓（创世 `25 QED`）+ `0x33` 1 小时分桶未成熟收益 + `0x02` 退网锁仓 + 滞后罚没前迟到分成，冷钱包自身余额及同钱包下其他诚实节点 100% 物理隔离。
