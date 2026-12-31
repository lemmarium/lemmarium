# 架构与原理解读

本页以工程视角拆解 Lemmarium 的核心设计权衡。若需完整数学公式推导与边界论证，请直接阅读 [技术白皮书](#/whitepaper)。

---

## 1. 为什么用 `Stub.lean` 替代传递 `.olean`？

在 Lean 4 生态里，一段只有几十行的重计算定理（例如包含 `decide +kernel` 的证明）编译后可能耗时数分钟，对应的完整二进制 `.olean` 产物也可能高达几十甚至上百 MB。如果区块链让每台节点从创世重新编译整棵历史定理库，网络会在几百条证明后就彻底无法同步。

Lemmarium 利用依赖类型论的**证明无关性（Proof Irrelevance）**：在命题宇宙 `: Prop` 中，任何下游定理是否成立，只取决于上游定理的**类型签名**与**公理闭包**，完全不取决于证明过程怎么写。

因此，当 `0x01 PROOF_SUBMIT` 通过 Lean 4.36.0 验证后，协议只把一份 **`0.5 ~ 2 KiB`** 的纯文本认证存根 **`Stub.lean`** 写入活跃状态树：

- 原模块的所有证明体与策略依赖（如 `Mathlib.Tactic.*`）被彻底剥离；
- 导出器强制调用 Lean C++ 内核原语 `Lean.Kernel.isDefEq` 逐一核对存根类型与原模块 `.thmInfo` 完全等价，杜绝美化打印偏差；
- 核验器通过 `env.getModuleIdxFor?` 校验每个上游存根来源并展开其真实传递公理，**彻底阻断公理洗白**；
- 即使历史证明堆叠至 **100 层深链**，新节点冷重编仅需 **`14.19 s`**（均值 `142 ms/层`），真正做到 **1-Hop 零祖先重算**。

---

## 2. 快慢双轨共识与异步盲验委员会

一条形式化证明的核验可能需要 10 秒到 5 分钟，而账本结算和状态同步需要稳定的 60 秒节奏。Lemmarium 将两者解耦为**快路径（异步盲验）**与**慢路径（60s BFT 终局）**：

```mermaid
flowchart LR
    Prover["研究员 / AI Prover<br/>(lemmarium-cli)"] -->|"0x50 源码派单"| Fast["快路径：盲验委员会<br/>m=3, k=2 (动态 3→5→7)<br/>两步 Commit-Reveal 抗抄袭"]
    Fast -->|"0x80 PASS / 0x81 REJECT<br/>确定性认证回执"| Slow["慢路径：60s Tendermint-Lite BFT<br/>W=4/5 见证人 · 4 棵 256-bit JMT"]
    Fast -->|"0x77 源码直推"| Arch["Archive DA 节点<br/>32 MiB Sector DRG + Sloth-256"]
    Arch -->|"0x78 DA 签收"| Slow
    Slow -->|"0x82 公告 + 16+4 RS-FEC"| Net["全球全节点 · catalog.sqlite · LemmaScan"]
```

### 防抄袭机制（两步盲承诺 Commit-Reveal）
如果验证委员会直接广播验真结果，懒节点完全可以等别人跑完直接抄签名领手续费。Lemmarium 通过三道锁堵死蹭签：
1. **盲承诺 (`0x51`)**：中签 Checker 独立跑完沙盒后，先广播 `SHA256(CBOR(["LMR_COMMITTEE_COMMIT_V1", outcome_hash, salt, node_id]))`；
2. **仅对已交卷者单播揭示 (`0x53`)**：收齐 $\ge k$ 份有效 `0x51` 后，只向同样提交了合法 `0x51` 的同组成员单播结论与签名；
3. **首张合法回执不可替换**：出块提议人锁定某笔交易收到的第一张合法 `0x80/0x81` 回执，后到的同结论回执哪怕签名更多也严禁替换。

### 全球低延迟分发（`iroh` QUIC BBRv3 + S2d RS-FEC + 强制纯直连）
区块头定长 $\le 512\text{ B}$，区块主体上限 `4,177,408 B`。小块（$\le 2\text{ KiB}$）直接随 `0x82` 公告内联，大块采用 `16+4` 系统 **Cauchy Reed-Solomon FEC**（20 片任收 16 片即可无损还原），经 `iroh` QUIC BBRv3 配合 Geo-RTT `75%/25%` 选邻分发。跨六大洲严苛弱网实测中，`3.98 MiB` 满块全网 P99 到达时间稳定在 **`4.46 ~ 5.92 s`**。此外，节点传输层通过 `DirectPathOnlyHook` 与发送前直连门禁严格禁止纯 Relay 传输业务数据——公共或自建 iroh Relay 仅用于 TLS 握手信令、STUN 与 NAT 打洞，4 秒内无法升级至直连 UDP 即主动拒连，并暴露 `lemmarium_p2p_relay_only_rejected_total` 指标。

---

## 3. 16 层目标树、抗抢跑承诺与 Mode-2 跨路线归功

```mermaid
flowchart TB
    G["父目标 G (赏金池 P)"]
    G --> R1["拆解路线 R1<br/>桥接权重 10% · 子目标 A 45% · 子目标 B 45%"]
    G --> Direct["Carol 的直交证明<br/>(引用了 Bob 的引理 A)"]
    R1 --> A["子目标 A (Bob 已证出)"]
    R1 --> B["子目标 B (未解)"]
    A -.->|"有效依赖命中 D_win"| Direct
    Direct -->|"Mode-2 跨路线自动穿透补偿 45%"| A
```

1. **可组合拆题 (`0x22 GOAL_DECOMPOSE`)**：任何研究员可将难题 $P$ 拆解为 $2 \dots 32$ 个子目标 $Q_1, \dots, Q_m$，并当场经 Lean 内核验真柯里化桥接定理 $Q_1 \to \dots \to Q_m \to P$；权重之和严格等于 `10,000 bps`，支持最多 **16 层** 递归嵌套。
2. **防抢跑承诺 (`0x23 GOAL_COMMIT`)**：解出高额悬赏题后，先提交绑定钱包与源码摘要的哈希承诺，在 `10 ~ 360` 块窗口内安心揭示；按时揭示退还 100% 押金，恶意占坑爽约则押金充入目标奖池。
3. **Mode-2 跨路线归功**：即使竞争对手绕开你的拆解路线直接一步闭合父题，只要其有效依赖闭包 $D_{\text{win}}$ 引用了你已证出的子引理，状态机便会在结算时按定点数 $S = 10^{12}$ 自顶向下递归穿透封顶归功，逐 `1 lemma` 守恒拨款，彻底杜绝“搭桥被白嫖”。

---

## 4. 两层纵深隔离与 `8 GiB` 云服务器友好设计

Lean 4 支持元编程与外部调用，直接在宿主机执行来路不明的源码存在严重安全隐患。每个验证任务必须穿透两道硬边界：

1. **词法规范化 + 静态预筛（`< 10 ms`）**：基于插值栈的规范化器消除换行、注释与尾随空白差异，静态拦截 `#eval`、`run_cmd`、`elab`、`macro`、`extern`、`unsafe`、`import Lean` 等逃逸原语。
2. **Linux 硬沙盒 (`bwrap + lmr-seccomp-v1 + cgroup v2`)**：
   - `--unshare-all --die-with-parent` 切断全部网络（含宿主机 `127.0.0.1`）与可写宿主机路径；
   - `lmr-seccomp-v1` 系统调用白名单阻断内核提权与危险 syscall；
   - `cgroup v2` 硬锁单通道 **`MemoryMax=6G`（`6,144 MiB` RSS）** 与 `TasksMax=48`。
3. **默认单通道串行（`node.json` `verifier.verify_lanes = 1`）**：配合 `512 MiB` 默认热缓存上限，常规 **8 GiB RAM** 服务器即使在满载重型证明下也保有充裕系统余量，绝不因并发 OOM 抖动；大内存服务器（16 GiB+）可由运维者在 `node.json` 中按需显式调高 `verifier.verify_lanes`。

---

## 5. 争议仲裁与 Cut-DAG 原地自愈

- **三档冷静期**：小额赏金（$E < \theta_{\text{inst}}$）由委员会至少 $2\times$ 底仓罚没覆盖，当块秒放；中额（$\ge \theta_{\text{inst}}$）锁 10 块（约 10 分钟）+ DA 确认；旗舰大赏（$\ge 10{,}000\text{ QED}$）锁 60 块（约 1 小时）+ 独立外审池门控。
- **5-of-4 独立复审庭（`0x02 PROOF_CHALLENGE`）**：任何发现假证或冤杀的人均可押金发起复审；确认委员会撒谎将永久吊销作恶节点并罚没其全部底仓（50% 奖挑战者、50% 销毁）。
- **原地治愈（`0x03 PROOF_PATCH`）**：若上游引理因罕见内核漏洞失效，全球任何人均可提交接口 `exported_decls_hash` 逐字节一致、依赖无环且公理干净的替代证明，单块内让整棵下游依赖树从 `TAINTED` 自动恢复为 `HEALED`。

---

## 6. 零 ZK 永久归档、后量子安全与无币治理

- **Archive DA（DRG + Sloth-256）**：源码按 `32 MiB` Sector 切分，用节点 ID 绑定的深度鲁棒图与不可并行延迟编码封存；热见证人每 5 块用仅需 `3 µs` 的无状态抽检核验真存真盘，无需任何 ZK 电路或 GPU。
- **数据面严格隔离**：`lemmarium-node` 的 Public RPC 仅提供 11 个 `O(1)` / 有界主键、目录（`lmr_getPeers`）与范围方法及静态分片目录水龙头（`GoalBundle / StubBundle`），Admin RPC 强制绑定 `127.0.0.1` + `0600` Bearer Token；公开检索和前端展示交由独立无头 Sidecar `lemmascan` 承担。
- **无币 80% 盲计票治理**：协议升级（LIP）与高危应急恢复均按 **1 活跃在岗节点 = 1 票** 计算（需达 80% 超级多数），不按持币量加权，避免资本操控数学基础标准。
