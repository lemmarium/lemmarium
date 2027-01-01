# 节点运维与质押手册

本手册面向验证节点（Hot Validator）与永久归档节点（Archive DA）运维者，覆盖从服务器选型、底座安装、`doctor --bench` 体检、`systemd` 部署、冷热分离质押并网，到优雅退网与无损换机迁移的完整生产 SOP。

> **运维 AI 助手快速接入**：自动化部署或日常排障可将精简版 [`skills/lemmarium-operator/SKILL.md`](#/skills/operator) 直接加载进运维 Agent。

---

## 1. 认证环境与硬件选型

> **强制平台要求 (`SPEC-02 §2.2.1`)**：所有参与共识与验真的节点必须运行在 **`x86_64-unknown-linux-gnu`**（推荐 **Ubuntu 26.04 LTS KVM 虚拟机或开启了 `[boot] systemd=true` 的 WSL2 `x86_64` Linux**）。

| 节点角色 | CPU（`x86_64` 高单核 IPC） | 内存 (RAM) | 磁盘 (NVMe SSD) | 内存与通道配置说明 |
| :--- | :--- | :--- | :--- | :--- |
| **早期 Devnet 轻负载节点** | 2–4 核 | **8 GiB** | 30 GiB+ | 默认 `verifier.verify_lanes = 1`（单通道串行 `MemoryMax=6G`）+ `512 MiB` 热缓存，稳定不 OOM |
| **生产热验证节点 (Hot)** | 4–8 核 | **8–16 GiB**（底线 8 GiB） | 100 GiB+ | 含 `bwrap + lmr-seccomp-v1 + cgroup v2`；仅在 `16+ GiB` 服务器上于 `node.json` 显式调高 `verifier.verify_lanes` |
| **生产归档节点 (Archive DA)** | 4–8 核 | **8–16 GiB**（推荐 16 GiB） | 250 GiB–1 TB+ | 永久保存源文本 Sector 与 PoRep 证明；若同机跑 `lemmascan` 建议 16 GiB |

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
> - 从源码编译的开发者，运行 `cargo build --release --locked --bin lemmarium-node --bin lemmarium-cli --bin lemmascan` 后执行 `sudo bash deploy/scripts/install-node.sh --from-source .`。

---

## 3. 初始化节点实例、体检并启动（`lemmarium-node init` + `doctor` + `systemd`）

### 3.1 单命令初始化 `/var/lib/lemmarium`（`config/`、`keys/`、`data/`）

`lemmarium-node init` 创建干净的 3 目录 `/var/lib/lemmarium`，自动从 `https://r2.lemmarium.org/networks/<network>/`（或本地 `--genesis-dir`）拉取并校验 `SHA256SUMS.txt` 与公开创世，生成 `config/node.json`，保留已有或新建 `0600` `keys/node.key.json`，导出零私钥 `config/node.pub.json`，并自动将属主设为 `lemmarium:lemmarium`（**不自动启动**）：

```bash
# 先在本机离线生成冷钱包获取 64 位收款地址（`lemmarium-cli wallet new && lemmarium-cli wallet info`）
# 加入官方 Devnet（--reward-wallet 为必填项防止奖励打入黑洞；Archive DA 加 --archive；离线创世加 --genesis-dir ./public）
sudo lemmarium-node init --network devnet --reward-wallet <你的64位冷钱包地址>
```

### 3.2 离线体检与正式启动

```bash
# 自动发现 /opt/lemmarium/{lean-v4.36.0, harness, foundation}，须看到 Result: READY 且单核 ≤ 2,449 ms/CU
sudo lemmarium-node doctor --bench

# 体检通过后启动常驻服务（或直接前台运行 `sudo lemmarium-node --home /var/lib/lemmarium`）
sudo systemctl enable --now lemmarium-node
sudo journalctl -u lemmarium-node -f

# 随时离线复验共享 Mathlib 底座完整性：
python3 /opt/lemmarium/harness/tools/install_foundation.py --verify-only --dest /opt/lemmarium/foundation
```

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

> **生产安全红线（Testnet / Mainnet）**：永远不要把存有真实资产的 `wallet.json` 私钥上传到公网验证节点！

等待节点同步追平至网络最新区块高度后：

- **Devnet 单机快速一步入席**（使用默认 `~/.lemmarium/wallet.json` 与自动发现的本机 `webui.token`）：
  ```bash
  lemmarium-cli wallet new && lemmarium-cli faucet --wait
  sudo lemmarium-cli bond            # 普通验证节点（Archive DA 加 --archive）
  ```
- **Testnet / Mainnet 生产冷热分离注册**（创世底仓门槛 **`25 QED`**）：

```bash
# 步骤 1（在节点服务器上执行）：签发不含任何私钥的公开注册凭证 reg.json
sudo lemmarium-cli admin sign-register \
  --funder "<FUNDER_WALLET_ID>" \
  --reward-wallet "<REWARD_WALLET_ID>" \
  --archive false \
  --out /tmp/reg.json

# 步骤 2：把 /tmp/reg.json 传回你本地存有 wallet.json 的机器

# 步骤 3（在本地钱包机器上执行）：提交 0x11 NODE_BOND（自动按当前 network 默认 RPC 与底仓门槛执行）
# 若为 Mainnet，先执行一次：lemmarium-cli network mainnet
lemmarium-cli node-bond \
  --reg-spec ./reg.json \
  --wait
```

入块后，节点将在下一个 Epoch 自动进入活跃花名册参与出块与判题委员会，连续在线满 24 小时（`1,440` 块）后达到完全成熟状态。所有区块/判题/归档收益均直接结算至 `--reward-wallet`，与节点热身份解耦。

---

## 5. 优雅退网与运行期状态变更

当你计划下线节点或回收 `25 QED` 质押底仓时，务必先发起优雅退网：

```bash
# 发起优雅退网（停止后续排班，24 小时冷静锁仓结束后底仓自动退还至 reward_wallet）
sudo lemmarium-cli admin leave

# 若改变主意取消退网，或在线切换 Archive 归档声明，可发送心跳：
sudo lemmarium-cli admin heartbeat --archive true
```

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
