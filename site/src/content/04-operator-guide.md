# 节点运维与质押手册

本手册面向验证节点（Hot Validator）与永久归档节点（Archive DA）运维者，覆盖从服务器选型、底座安装、`doctor --bench` 体检、`systemd` 部署、冷热分离质押并网，到优雅退网与无损换机迁移的完整生产 SOP。

> **运维 AI 助手快速接入**：自动化部署或日常排障可将精简版 [`skills/lemmarium-operator/SKILL.md`](#/skills/operator) 直接加载进运维 Agent。

---

## 1. 认证环境与硬件选型

> **强制平台要求 (`SPEC-02 §2.2.1`)**：所有参与共识与验真的节点必须运行在 **`x86_64-unknown-linux-gnu`**（推荐 **Ubuntu 26.04 LTS KVM 虚拟机或开启了 `[boot] systemd=true` 的 WSL2 `x86_64` Linux**）。

| 节点角色 | CPU（`x86_64` 高单核 IPC） | 内存 (RAM) | 磁盘 (NVMe SSD) | 内存与通道配置说明 |
| :--- | :--- | :--- | :--- | :--- |
| **早期 Devnet 轻负载节点** | 2–4 核 | **8 GiB** | 30 GiB+ | 默认 `--verify-lanes 1`（单通道串行 `MemoryMax=6G`）+ `512 MiB` 热缓存，稳定不 OOM |
| **生产热验证节点 (Hot)** | 4–8 核 | **8–16 GiB**（底线 8 GiB） | 100 GiB+ | 含 `bwrap + lmr-seccomp-v1 + cgroup v2`；仅在 `16+ GiB` 服务器上显式调高 `--verify-lanes` |
| **生产归档节点 (Archive DA)** | 4–8 核 | **8–16 GiB**（推荐 16 GiB） | 250 GiB–1 TB+ | 永久保存源文本 Sector 与 PoRep 证明；若同机跑 `lemmascan` 建议 16 GiB |

**专属端口规划（`31415` π 系列，避开以太坊 `8545/8546/9000` 与 Prometheus `9100`）**：
- **必须放行入站**：**UDP `31415`**（`iroh` QUIC BBRv3 P2P 网络；节点内核已强制禁止经 Relay 传输业务数据，公共 Relay 仅用于 STUN/NAT 打洞信令）；
- **严禁公网暴露**：`--admin-listen 127.0.0.1:31417`（本地管理接口）与 `--metrics-listen 127.0.0.1:31418`；
- **按需经反代暴露**：`--rpc-listen 127.0.0.1:31416`（若需对外提供 RPC，建议前置 Caddy/Nginx 限流）。

---

## 2. 安装系统依赖、Lean 4.36.0 与编译节点

```bash
# 1. 安装沙盒与归档依赖（Ubuntu / Debian）
sudo apt-get update && sudo apt-get install -y \
  bubblewrap zstd python3 curl build-essential pkg-config libssl-dev

# 2. 安装官方 Lean 4.36.0 工具链（通过 elan）
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh -s -- -y --default-toolchain leanprover/lean4:v4.36.0

# 3. 拉取仓库并编译 release 二进制（lemmarium-node 与 lemmarium-cli）
git clone <LEMMARIUM_REPO_URL> lemmarium
cd lemmarium
cargo build --release --locked --bin lemmarium-node --bin lemmarium-cli
```

---

## 3. 零信任安装 Stripped Mathlib v4.36.0 底座包

官方发布物已托管在 Cloudflare R2（`https://r2.lemmarium.org/mathlib/v4.36.0/lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst`，经 `zstd --ultra -22` 压缩后仅 **`471.8 MiB`**，解压展开为 `2.14 GiB`、`36,583` 个不含 `.olean.private` 的只读文件，内含 `Lemmarium.*.olean` 验证器）。

使用内置原子安装脚本即可**一行命令**从 `r2.lemmarium.org` 拉取并自动校验锁定压缩包 SHA-256（`dce0392c...`）、逐文件哈希与 `files_merkle_root`（`mathlib_manifest_sha256 = d6eb8e72...`）后原子切换至目标目录（如使用离线包可额外加 `--source /path/to/file.tar.zst`）：

```bash
python3 ./harness/tools/install_foundation.py --dest /var/lib/lemmarium/foundation
```

之后随时可以离线复验底座完整性：

```bash
python3 ./harness/tools/install_foundation.py \
  --verify-only --dest /var/lib/lemmarium/foundation
```

---

## 4. 全链路体检与单核基准测试 (`doctor --bench`)

并网前务必运行 `doctor --bench`，它会真实检查内存/磁盘、512 MiB 栈限、`bwrap + lmr-seccomp-v1`、`cgroup v2`、Lean 4.36.0、底座哈希并拉起真实沙盒进行单核 `ms/CU` 标定：

```bash
./target/release/lemmarium-node doctor \
  --network devnet \
  --data-dir /var/lib/lemmarium/data \
  --foundation-dir /var/lib/lemmarium/foundation \
  --bench
```

- 必须看到 **`Result: READY`**；
- 单核标定速度须满足 **`≤ 2,449 ms/CU`**（目标参考基线 `2,041 ms/CU`）。

---

## 5. 一键部署并启动守护进程

### 方式 A：分发包极简一键安装（Devnet 推荐）

如果协调方已通过 `lemmarium-node init-devnet` + `deploy/scripts/pack_devnet_kit.sh` 打包分发包（轻量包仅约 30 MiB，安装时自动从 `https://r2.lemmarium.org/mathlib/v4.36.0/` 拉取并双哈希校验底座；亦支持含本地底座的全离线大包），解压后只需一行命令：

```bash
tar -xf lemmarium-devnet1-kit.tar && cd lemmarium-devnet1-kit
sudo ./setup.sh --key ../seed-1.key.json --archive   # 普通热节点去掉 --archive
```

### 方式 B：从源码手动 `systemd` 部署

```bash
# 生产服务器系统模式（自动创建 lemmarium 用户、自动从 r2.lemmarium.org 拉取并验签底座、写入加固 systemd unit）
sudo bash deploy/scripts/install_node.sh \
  --mode system \
  --network devnet \
  --node-bin ./target/release/lemmarium-node \
  --cli-bin ./target/release/lemmarium-cli \
  --harness-dir ./harness \
  --archive   # 标准热节点请去掉 --archive；离线安装可加 --foundation-tarball ./file.tar.zst
```

将目标网络的创世文件包（`genesis.cbor`、`genesis.json`、`genesis-goals.cbor.zst`、`bootstrap.toml`，`bootstrap.toml` 支持直接写常驻入口域名如 `seed0.devnet.lemmarium.org:31415`）复制到 `/etc/lemmarium/`，检查 `/etc/lemmarium/node.env`（默认 `0.0.0.0:31415` / `127.0.0.1:31416` / `127.0.0.1:31417`），然后启动：

```bash
sudo systemctl enable --now lemmarium-node
sudo journalctl -u lemmarium-node -f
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

## 6. 免许可质押并网（`0x11 NODE_BOND`）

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

## 7. 优雅退网与运行期状态变更

当你计划下线节点或回收 `25 QED` 质押底仓时，务必先发起优雅退网：

```bash
# 发起优雅退网（停止后续排班，24 小时冷静锁仓结束后底仓自动退还至 reward_wallet）
sudo lemmarium-cli admin leave

# 若改变主意取消退网，或在线切换 Archive 归档声明，可发送心跳：
sudo lemmarium-cli admin heartbeat --archive true
```

---

## 8. 服务器升级与迁机指南（两套方案对比）

在 Lemmarium 中，**`node_id` 仅代表一台在线机器的身份与 24 小时在网成熟度凭证**，并不持有你的 QED 收益（收益全在 `reward_wallet` 里）。因此给验证节点换更大服务器时，强烈优先采用**方案 A**。

### 方案 A（推荐）：新 `node_id` 零停机冷替换

- **优点**：**0% 双签风险、零业务中断**，最健康、最适合生产环境；
- **前置**：临时多准备一份质押底仓（`25 QED`），旧节点退网后 24 小时自动全额退回。

操作步骤：
1. 在新服务器上安装依赖、底座包并通过 `doctor --bench`，使用全新 `node.key.json` 启动同步至最新高度；
2. 对新节点执行第 6 节的冷热分离 `admin sign-register` → `node-bond --reg-spec` 并网；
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
