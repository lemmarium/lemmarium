# 节点运维与质押手册

本手册面向验证节点（Hot Validator）与永久归档节点（Archive DA）运维者，覆盖从服务器选型、底座安装、`doctor --bench` 体检、`systemd` 部署、冷热分离质押并网，到优雅退网与无损换机迁移的完整生产 SOP。

> **运维 AI 助手快速接入**：自动化部署或日常排障可将精简版 [`skills/lemmarium-operator/SKILL.md`](#/skills/operator) 直接加载进运维 Agent。

---

## 1. 认证环境与硬件选型

> **强制平台要求 (`SPEC-02 §2.2.1`)**：所有参与共识与验真的节点必须运行在 **`x86_64-unknown-linux-gnu`**（推荐 **Ubuntu 26.04 LTS KVM 虚拟机或开启了 `[boot] systemd=true` 的 WSL2 `x86_64` Linux**）。

| 节点角色 | CPU（`x86_64` 高单核 IPC） | 内存 (RAM) | 磁盘 (NVMe SSD) | 内存与通道配置说明 |
| :--- | :--- | :--- | :--- | :--- |
| **Archive DA 归档节点（默认推荐）** | 2–8 核 | **8–16 GiB**（同机跑 `lemmascan` 推荐 16 GiB） | **50 GiB–1 TB+** | 永久保存所有 `PASS` 证明源码与证据（单副本 `256 MiB` 封存大包 `pack_*.sealed`，无小文件 inode 爆炸），可参与归档池分成并支撑本机 `lemmascan` 源码浏览 |
| **Hot 热验证节点（轻量模式）** | 2–8 核 | **8–16 GiB**（底线 8 GiB） | **20–100 GiB** | 不带 `--archive`；默认 `verifier.verify_lanes = 1`（单通道串行 `MemoryMax=6G`）+ 硬顶 `≤ 1.5 GiB` LRU 热缓存，仅在 `16+ GiB` 服务器上于 `node.json` 调高 `verify_lanes` |

### 存储模式与年均磁盘增长估算（`SPEC-03 §3.1`）

两类节点共用约 **`~4 GiB` 只读底座**（`/opt/lemmarium`：Lean 4.36.0 工具链 `~1.8 GiB` + Stripped Mathlib v4.36.0 `~2.14 GiB`，只下载一次）。`/var/lib/lemmarium/data` 的年均增量估算：

| 模式 | 初始化参数 | 存储机制 | 年均增量估算 |
| :--- | :--- | :--- | :--- |
| **Archive DA 归档节点（默认推荐）** | **带 `--archive`** | 永久保存全网所有 `PASS` 源码与关键挑战证据，按 `256 MiB`（`8 × 32 MiB` Sector）DRG+Sloth-256 单副本封存，不留冗余明文 | **Devnet / 早期**：**1～5 GiB / 年**<br>**稳态主网**：约 **10 GiB / 年**（`5～20 GiB / 年`，约 `40` 个 inode/年）<br>**高负载满载**：`50～150 GiB / 年` |
| **Hot 热节点（轻量模式）** | **不带 `--archive`** | 仅保留不可剪裁状态树与活跃 `Stub.lean`；热缓存硬锁 **`≤ 1.5 GiB` LRU**，满额自动淘汰老块原文与冷 `.olean` | **约 0.5～1 GiB / 年**（热缓存锁死 `≤ 1.5 GiB` 不随年份膨胀 + 块头流水 `~0.4 GiB/年` + 每十万条活跃定理存根仅 `~30 MiB`） |

**专属端口规划（`31415` π 系列，避开以太坊 `8545/8546/9000` 与 Prometheus `9100`）**：
- **必须放行入站**：**UDP `31415`**（`iroh` QUIC BBRv3 P2P 网络；节点内核已强制禁止经 Relay 传输业务数据，公共 Relay 仅用于 STUN/NAT 打洞信令）；
- **严禁公网暴露**：`config/node.json` 中的 `listen.admin`（`127.0.0.1:31417` 本地管理接口）与 `listen.metrics`（`127.0.0.1:31418`）；
- **按需经反代暴露**：`listen.rpc`（`127.0.0.1:31416`，若需对外提供 RPC，建议前置 Caddy/Nginx 限流）。

---

## 2. 安装只读共享运行环境（`install-node.sh`）

面向 **Linux `x86_64`** 验证节点、归档节点与 LemmaScan Sidecar（脚本直接从 GitHub 仓库 [`deploy/scripts/install-node.sh`](https://github.com/lemmarium/lemmarium/blob/main/deploy/scripts/install-node.sh) 抓取，二进制从 GitHub Releases 下载并校验 SHA-256，统一安装至系统空间并原生适配 `systemd`）：

```bash
# 系统级一键安装：/usr/local/bin/{lemmarium-node, lemmarium-cli, lemmascan}
# + 共享验证底座 /opt/lemmarium/{lean-v4.36.0, harness, foundation}
# + systemd 服务模板 /etc/systemd/system/{lemmarium-node.service, lemmascan.service}
curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-node.sh | sudo bash
```

> **三层清晰解耦**：`install-node.sh` **只装只读软件、共享底座与 `systemd` 单元，绝不碰 `/var/lib/lemmarium`、不生密钥、不写 `node.json`、也不启动任何服务**。
> - **Ubuntu 26.04 代理环境特别提示（`sudo-rs`）**：Ubuntu 26.04 默认采用 Rust 版 `sudo-rs`，它会直接忽略 `-E` 参数导致 `http_proxy` / `https_proxy` 丢失（下载 `579.5 MiB` Lean 工具链与 `471.8 MiB` Mathlib 会退回裸连变慢）。若本机或 WSL 2 需走代理，请显式使用 `sudo env` 透传：
>   ```bash
>   curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-node.sh \
>     | sudo env http_proxy="$http_proxy" https_proxy="$https_proxy" HTTP_PROXY="$HTTP_PROXY" HTTPS_PROXY="$HTTPS_PROXY" bash
>   ```
> - 从源码编译的开发者，运行 `cargo build --release --locked --bin lemmarium-node --bin lemmarium-cli --bin lemmascan` 后执行 `sudo bash deploy/scripts/install-node.sh --from-source .`。

---

## 3. 初始化节点实例、体检并启动（`lemmarium-node init` + `doctor` + `systemd`）

### 3.1 单命令初始化 `/var/lib/lemmarium`（`config/`、`keys/`、`data/`）

> **先理清两把钥匙的区别**：
> 1. **收款钱包地址（64 位 `wallet_id`）**：先用 `lemmarium-cli wallet new`（建议在本地冷钱包机，或在 Devnet 服务器用普通用户执行）拿到公开的 64 位小写十六进制 `Wallet:` 地址——**只把这 64 位地址传给 `--reward-wallet`，绝不把 `wallet.json` 私钥上传到生产节点服务器**。
> 2. **节点身份私钥（`/var/lib/lemmarium/keys/node.key.json`）**：负责共识与 P2P，由 `lemmarium-node init` 自动在服务器上生成并锁定 `0600` 权限，无需手动创建。

`lemmarium-node init` **只做静态初始化，绝不连接任何 P2P 节点，也不启动服务**：它会创建干净的 3 目录 `/var/lib/lemmarium`，从 `https://r2.lemmarium.org/networks/<network>/`（或本地 `--genesis-dir`）通过 HTTPS 拉取并校验 `SHA256SUMS.txt`、创世文件与 `bootstrap.toml`，生成默认开启 `bundles.export_on_start = true` 的 `config/node.json`，保留已有或新建 `0600` `keys/node.key.json`，导出零私钥 `config/node.pub.json`，并自动将属主设为 `lemmarium:lemmarium`：

```bash
# 默认带上 `--archive` 初始化为 Archive DA 归档节点；若跑轻量 Hot 热节点，去掉 `--archive` 即可
# `--reward-wallet` 为强制必填项（拒绝全零黑洞地址）；有代理时用 `sudo env http_proxy=... https_proxy=...`
sudo lemmarium-node init \
  --network devnet \
  --reward-wallet <你的64位冷钱包地址> \
  --archive
```

### 3.2 离线体检与正式启动

```bash
# 自动发现 /opt/lemmarium/{lean-v4.36.0, harness, foundation}，须看到 Result: READY 且单核 ≤ 2,449 ms/CU
sudo lemmarium-node doctor --bench

# 体检通过后启动常驻服务（此时才会读取 config/bootstrap.toml 建立 P2P 连接并追平区块）
sudo systemctl enable --now lemmarium-node
sudo journalctl -u lemmarium-node -f

# 随时离线复验共享 Mathlib 底座完整性：
python3 /opt/lemmarium/harness/tools/install_foundation.py --verify-only --dest /opt/lemmarium/foundation
```

### 3.3 热节点快速冷启动（`--sync-mode checkpoint`，可选）

全历史同步（默认 `--sync-mode full`）已内置按页合并 SQLite 事务与 AIMD 自适应分页（快链路自动升至 `64` 块/页、跨境弱网丢包自动平滑降档至 `8/4` 块/页，零超时卡死）。如果你部署的是**不带 `--archive` 的 Hot 热验证节点**，且所处网络跨洲高丢包或链已运行较久，可启用**可信检查点快照同步**——先通过公网 HTTPS 拉取并零信任验真最新状态快照（及对应 `StubBundle`），再由 P2P 补齐检查点之后的少量增量块（实测跨境 20% 丢包链路冷启动追平约 **10～15 秒**）：

> **约束**：Archive DA 节点（`--archive`）必须保持默认 `--sync-mode full` 以保留完整历史区块与 DA 分片，启用 `--sync-mode checkpoint` 会在启动校验阶段直接拒绝。

1. **多源核对最新检查点锚点 `<HEIGHT>:<MANIFEST_SHA256>`**（建议与官方 RPC、LemmaScan 或自有已有节点交叉比对，勿盲信单一陌生来源）：
   ```bash
   curl -s -X POST https://devnet-api.lemmarium.org/ \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"lmr_getBundleManifest","params":{"kind":"state"}}'
   ```
   从返回 JSON 中读取 `result.height` 与 `result.manifest_sha256`。

2. **在 `/var/lib/lemmarium/config/node.json` 写入检查点配置**（也可通过命令行 `--sync-mode checkpoint --trusted-checkpoint <HEIGHT>:<SHA256> [--checkpoint-url <URL>]` 传入）：
   ```json
   {
     "sync_mode": "checkpoint",
     "trusted_checkpoint": "<HEIGHT>:<MANIFEST_SHA256>"
   }
   ```
   - `checkpoint_url` 可省略：默认自动按顺序读取 `config/bootstrap.toml` 中的 `default_rpc_urls`；如需指定自有归档节点或镜像 RPC，再显式添加 `"checkpoint_url": "https://..."`（Testnet / Mainnet 强制 `https://`）。
   - **安全与幂等保障**：任意 1 bit 篡改、签名/JMT 根不匹配、HTTP 3xx 重定向或下载失败均会 **fail-closed 立即退出**（绝不静默退回 full sync）；一旦节点同步达到或超过 `<HEIGHT>`，后续重启会自动跳过快照下载，无需急着修改 `node.json`。

> **未质押同步期（Observer）与主网哨兵分层**：在执行第 4 节 `bond` 之前，节点处于**全同步只读状态**，可自由测试环境、查询本地 RPC 或重启重装，对全网出块 **0 影响**。到主网阶段，新节点在 `bond` 前的追块与外部浏览器只读查询统一经公共 Archive / Sentry 哨兵入口完成，核心验证者节点则只与链上已质押花名册对端直连，兼顾「先追平再 `bond`」平滑入网与核心抗 DDoS 保护。

### 日常健康巡检

```bash
# 探针脚本（默认连 http://127.0.0.1:31416，可接入 cron 或监控告警）
bash deploy/scripts/healthcheck.sh \
  --data-dir /var/lib/lemmarium/data \
  --min-peers 1 --min-height 1

# 通过仅限回环的 Admin RPC 查看本机节点身份与 Peer（自动发现 127.0.0.1:31417 与 webui.token）
sudo lemmarium-cli admin info
sudo lemmarium-cli admin peers

# 若要在节点服务器上让 lemmarium-cli 默认查询本机 Public RPC（127.0.0.1:31416），可切换：
lemmarium-cli network local   # 切回官方公共 Devnet 入口：lemmarium-cli network devnet
```

---

## 4. 免许可质押并网（`0x11 NODE_BOND`）

`0x11 NODE_BOND` 是一笔原子双签链上账本交易：由**出资钱包**签名锁出 `≥ 25 QED` 保证金底仓，同时载荷内嵌由**运行中节点私钥**签发的 `NodeRegisterSpec`（包含节点身份签名与 BLS PoP，防止冒名抢注与奖励劫持）。

> **生产安全红线（Testnet / Mainnet）**：永远不要把存有真实资产的 `wallet.json` 私钥上传到公网验证节点！

等待节点同步追平至网络最新区块高度（且确认钱包已有 **`≥ 26 QED`**——含 `25 QED` 底仓与少量手续费）后：

- **Devnet 单机快速一步入席**（协议限速水龙头每块每地址 `1 QED` / 60s，可向协调方直接要一笔 `26 QED` 转账，或跑 `for i in $(seq 1 26); do lemmarium-cli faucet --wait; done` 领满）：
  ```bash
  # 注意：加 `sudo` 后 `$HOME` 会切到 `/root`，务必用 `-k "$HOME/.lemmarium/wallet.json"` 显式指向当前用户钱包
  # 默认带 `--archive`；若第 3 节初始化的是不带 `--archive` 的热节点，这里也去掉 `--archive`
  sudo lemmarium-cli bond \
    --rpc http://127.0.0.1:31416 \
    -k "$HOME/.lemmarium/wallet.json" \
    --archive
  ```
- **Testnet / Mainnet 生产冷热分离注册**（创世底仓门槛 **`25 QED`**，钱包私钥绝不上服务器）：

```bash
# 步骤 1（在节点服务器上执行）：签发不含任何私钥的公开注册凭证 reg.json
# 默认 `--archive true`；若为热节点，改为 `--archive false`
sudo lemmarium-cli admin sign-register \
  --funder "<FUNDER_WALLET_ID>" \
  --reward-wallet "<REWARD_WALLET_ID>" \
  --archive true \
  --out /tmp/reg.json

# 步骤 2：把 /tmp/reg.json 传回你本地存有 wallet.json 的机器

# 步骤 3（在本地钱包机器上执行）：提交 0x11 NODE_BOND（自动按当前 network 默认 RPC 与底仓门槛执行）
# 若为 Mainnet，先执行一次：lemmarium-cli network mainnet
lemmarium-cli node-bond \
  --reg-spec ./reg.json \
  --wait
```

入块后，节点即加入活跃花名册参与出块与判题委员会（Devnet 支持 `1/1 → 2/2 → 2/3 → 3/4 → 4/5` 渐进强化），连续在线满 1 个 Epoch 后达到完全成熟状态。所有区块/判题/归档收益均直接结算至 `--reward-wallet`，与节点热身份解耦。

---

## 5. 优雅退网、运行期变更与 Devnet 渐进 BFT 纪律

当你计划下线节点、换机或回收 `25 QED` 质押底仓时，**关机前务必先发起优雅退网**：

```bash
# 发起优雅退网（停止后续排班，1 个 Epoch 解锁期结束后底仓自动退还至 reward_wallet）
sudo lemmarium-cli admin leave

# 若改变主意取消退网，或在线切换 Archive 归档声明，可发送心跳：
sudo lemmarium-cli admin heartbeat --archive true
```

> **Devnet 渐进 BFT 伸缩与 `2/2` 档位防踩坑**：
> - 开启 `allow_single_node_bootstrap = true` 的 Devnet 允许席位在 `1 ↔ 2 ↔ 3 ↔ 4 ↔ 5+` 之间双向伸缩（只要剩余在席节点仍能凑齐法定票数，退席节点即可平滑移除；Testnet/Mainnet 则硬锁 `min_seats = 4`）。
> - **特别注意 `W = 2`（法定票数 `2/2`）最脆弱档**：当全网仅有 2 个在席节点时，若第 2 台机器**未执行 `admin leave` 就直接关机或删除 `keys/node.key.json`**，剩余单节点凑不够 `2/2` 会导致全网暂停出块。建议折腾完环境再 `bond`，尽量拉齐 2 位协作者快速跨过 `2/2` 进入 `2/3` 容错档。

---

## 6. 服务器升级与迁机指南（两套方案对比）

在 Lemmarium 中，**`node_id` 仅代表一台在线机器的身份与 24 小时在网成熟度凭证**，并不持有你的 QED 收益（收益全在 `reward_wallet` 里）。因此给验证节点换更大服务器时，强烈优先采用**方案 A**。

### 方案 A（推荐）：新 `node_id` 零停机冷替换

- **优点**：**0% 双签风险、零业务中断**，最健康、最适合生产环境；
- **前置**：临时多准备一份质押底仓（`25 QED`），旧节点退网后 24 小时自动全额退回。

操作步骤：
1. 在新服务器上安装依赖、底座包并通过 `doctor --bench`，使用全新 `node.key.json` 启动同步至最新高度；
2. 对新节点执行第 4 节的冷热分离 `admin sign-register` → `node-bond --reg-spec` 并网；
3. 等待新节点在线满 **24 小时** 成熟（若是 Archive 节点，同时确认已完成初始 Sector 封存）；
4. 登录**旧服务器**执行 `admin leave`，等待 24 小时旧底仓自动退还至 `reward_wallet` 后销毁旧机器。

### 方案 B：原身份同 `node_id` 停机迁移（仅在确实无法临时周转第二份底仓时使用）

> **致命红线**：绝对禁止新旧两台机器同时加载同一份 `keys/node.key.json`！一旦同一高度/轮次出现双签（`0x66 DOUBLE_SIGN_REPORT`），节点底仓将被永久罚没并拉入黑名单。

严格按顺序执行：
1. **彻底停止并禁用旧机器上的服务**，确认进程为零：
   ```bash
   sudo systemctl disable --now lemmarium-node
   pgrep -a lemmarium-node   # 必须完全无输出！
   ```
2. **强制静默等待至少 2 个完整块周期（`≥ 2 分钟`）**，确保旧节点在网的 BFT 投票与委员会定时任务全部过期；
3. **打包搬迁完整数据目录**（缺一不可，尤其是 **`consensus.wal`**，它是防止重启后同高双签的核心状态文件）：
   - `keys/node.key.json`（保持 `0600` 权限）
   - `consensus.wal`
   - `state.sqlite`（连同 `-wal` / `-shm`）
   - `archive/`（如为 Archive DA 节点）
4. 在新机器恢复目录归属与权限（`chown -R lemmarium:lemmarium`、`chmod 0600 keys/node.key.json`），运行 `doctor --bench` 通过后再启动 `lemmarium-node`；
5. **立即从旧服务器彻底删除（`shred -u`）`keys/node.key.json`**，防止后续误重启造成双签事故。

---

## 7. 创世协调方速查：单机 Devnet 与多机零私钥创世仪式（`lemmarium-genesis`）

普通节点加入已有网络**无需运行** `lemmarium-genesis`；本节仅供需要从第 0 块拉起全新网络的协调方参考。

### 7.1 Devnet 一键创世（单节点渐进式或 `--nodes 4` 多机）
> **切勿在 git 仓库目录内运行 `--out ./devnet-out`**，避免将隔离生成的 `keys/seed-*.key.json` 误留在工作树内。

```bash
# 默认 1 节点主网对齐 Devnet（--reward-wallet 必填且拒绝全零地址；自动编入同级 lemmarium-genesis-goals/manifest.toml）
# 多机 4 节点真实 3/4 BFT 演练可追加 `--nodes 4 --archives 2`
lemmarium-genesis devnet \
  --entrypoint devnet-n0.lemmarium.org \
  --reward-wallet <协调方冷钱包64位ID> \
  --out ./devnet-out

# 上传 R2 `networks/devnet/` 前强制核验 SHA256SUMS.txt、CBOR/JSON 一致性与零私钥防泄露
lemmarium-genesis verify ./devnet-out/public
```
- 仅把 `./devnet-out/public/` 下 6 个零私钥公开文件上传至对象存储（R2）；
- 将 `./devnet-out/keys/seed-0.key.json` 放至 `seed-0` 的 `/var/lib/lemmarium/keys/node.key.json`（`0600`）后再执行 `lemmarium-node init --network devnet --reward-wallet <64位ID> --archive`。

### 7.2 Testnet / Mainnet 零私钥多方创世仪式（`lemmarium-genesis ceremony`）
生产与测试网严禁协调方代生私钥（`ceremony` 在 `testnet` 与 `mainnet` 下均在代码级禁止 `--generate-keys`，`mainnet` 下亦禁止 `[devnet_overrides]`）：
1. **各创世运营方（≥ 4 家）各自在本机生成密钥并导出零私钥公钥文件**：
   ```bash
   sudo lemmarium-node keygen \
     --name val-0 \
     --reward-wallet <本运营方64位冷钱包ID> \
     --archive \
     --direct-addr n0.testnet.lemmarium.org:31415 \
     --out-pub ./val-0.pub.json
   ```
2. **协调方汇总 `*.pub.json` 编写 `network-spec.toml` 并编译核验**：
   ```toml
   network = "testnet"   # 或 "mainnet"
   genesis_seed = "sha256:<多方共同见证的32字节随机种子HEX>"
   initial_foundation = "mathlib-v4.36.0"
   mathlib_manifest_sha256 = "sha256:d6eb8e7211d2fe816e2fda3b84ad374cdcf4b90827a6a6829cf46e39619d5c8e"
   allow_public_iroh_relays = true
   iroh_relays = []
   default_rpc_urls = ["https://testnet-api.lemmarium.org"]
   mathlib_mirrors = ["https://r2.lemmarium.org/mathlib/v4.36.0/"]
   goals_manifest = "../lemmarium-genesis-goals/manifest.toml"

   [[nodes]]
   name = "val-0"
   pubkey_file = "operators/val-0.pub.json"
   # ... 至少 4 个 [[nodes]]
   ```
   ```bash
   lemmarium-genesis ceremony --spec ./network-spec.toml --out ./testnet-public
   lemmarium-genesis verify ./testnet-public
   ```
3. 上传公开目录至 R2 并公布 `Genesis Hash`，各运营方用 `sudo lemmarium-node init --network testnet --genesis-hash <HASH> --reward-wallet <各自ID> --archive`（自动保留已有 `keys/node.key.json`）同步开机，≥ 3/4 上线后自动产出第 1 块。
