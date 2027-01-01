# Lemmarium Node Operator Quickstart (`x86_64` Linux / WSL2)

> **认证运行环境 (`SPEC-02 §2.2.1`)**：所有参与共识判题（Checker）的验证节点必须运行在 **`x86_64-unknown-linux-gnu`**（推荐 **Ubuntu 26.04 LTS KVM 虚拟机或 WSL2 `x86_64` Linux + `systemd=true`**）。

> **三层清晰解耦**：
> 1. **只读共享运行环境 (`install-node.sh`)**：仅安装二进制与 `/opt/lemmarium/{lean-v4.36.0, harness, foundation}`（用户模式为 `~/.local/share/lemmarium-runtime/`），绝不碰 `<home>` 或密钥；
> 2. **单节点实例初始化 (`lemmarium-node init`)**：一键创建干净的 3 目录 `<home>`（`config/`、`keys/`、`data/`），拉取并核验 `SHA256SUMS.txt` 公开创世、生成 `node.json` 与 `0600` 私钥；
> 3. **纯运行 (`lemmarium-node --home <DIR>`)**：只读 `<home>/config/` + `<home>/keys/`，仅向 `<home>/data/` 写入状态。

---

## 0. 硬件配置参考

| 角色 / 阶段 | CPU (`x86_64` 高单核 IPC) | 内存 (RAM) | 磁盘 (NVMe SSD) | 备注 |
| :--- | :--- | :--- | :--- | :--- |
| **早期 Devnet (轻负载)** | 2–4 核 | 8 GiB | 30 GiB+ | 单沙箱串行上限 `MemoryMax=6G`（`node.json` 默认 `verifier.verify_lanes = 1`） |
| **生产热节点 (Hot)** | 4–8 核 | 8–16 GiB (底线 8 GiB) | 100 GiB+ | 含 `bwrap + lmr-seccomp-v1 + cgroup v2`；16+ GiB 可开多通道 |
| **生产归档节点 (Archive DA)** | 4–8 核 | 8–16 GiB (推荐 16 GiB) | 250 GiB–1 TB+ | 永久保存源文本 Sector 与 DA 证明；若同机跑 `lemmascan` 建议 16 GiB |

> **WSL2 用户注意**：请在 `/etc/wsl.conf` 启用 `[boot]\nsystemd=true` 后在 PowerShell 执行 `wsl --shutdown` 重启，以开启 `cgroup v2` 与 `systemd-run --user --scope`。

---

## 1. 一键安装只读共享运行环境 (`install-node.sh`)

```bash
# 生产服务器系统模式：安装二进制到 /usr/local/bin，Lean 4.36.0 + harness + R2 底座到 /opt/lemmarium/
curl -sSfL https://r2.lemmarium.org/install-node.sh | sudo sh

# 非 root / WSL2 用户模式（安装至 ~/.local/bin 与 ~/.local/share/lemmarium-runtime/）：
curl -sSfL https://r2.lemmarium.org/install-node.sh | sh

# 从本地源码构建安装：
cargo build --release --locked --bin lemmarium-node --bin lemmarium-cli --bin lemmascan
sudo bash deploy/scripts/install-node.sh --from-source .
```

随时离线复验共享 Stripped Mathlib v4.36.0 底座完整性（双 SHA-256 + 36,583 文件 Merkle 根）：

```bash
python3 /opt/lemmarium/harness/tools/install_foundation.py \
  --verify-only --dest /opt/lemmarium/foundation
```

---

## 2. 初始化 `<home>` 实例 (`lemmarium-node init`)

`lemmarium-node init` 自动创建 `<home>/{config, keys, data}`（默认：root 为 `/var/lib/lemmarium`，非 root 为 `~/.lemmarium/node`），从 `https://r2.lemmarium.org/networks/<network>/`（或本地 `--genesis-dir`）拉取并严格校验 `SHA256SUMS.txt`、创世哈希、种子题库 Merkle 根与 `bootstrap.toml`，生成 `<home>/config/node.json`，保留已有或新建 `0600` `<home>/keys/node.key.json`，并导出零私钥 `<home>/config/node.pub.json`（**绝不自动启动节点**）：

```bash
# 加入官方 Devnet（Archive DA 节点加 --archive；非 root / WSL2 去掉 sudo）
sudo lemmarium-node init --network devnet

# 使用离线/本地创世目录：
sudo lemmarium-node init --network devnet --archive --genesis-dir ./devnet-out/public
```

---

## 3. 节点环境体检与启动 (`doctor --bench` + `systemd`)

在正式并网前运行全链路体检（自动发现 `/opt/lemmarium/{lean-v4.36.0, harness, foundation}`；核查 CPU/RAM/磁盘、`bwrap + lmr-seccomp-v1`、`cgroup v2`、Lean 4.36.0、Stripped Mathlib 及单核 `ms/CU` 标定，须 `≤ 2,449 ms/CU` 且输出 `Result: READY`）：

```bash
sudo lemmarium-node doctor --bench
```

体检通过后手动启动：

```bash
# 系统常驻服务（推荐生产服务器）
sudo systemctl enable --now lemmarium-node
sudo journalctl -u lemmarium-node -f

# 或前台直接运行（纯执行模式，仅读 <home>/config & keys，写 <home>/data）
sudo lemmarium-node --home /var/lib/lemmarium
```

### 探针健康检查 & 非创世节点入席

```bash
bash deploy/scripts/healthcheck.sh \
  --rpc-url http://127.0.0.1:31416 \
  --data-dir /var/lib/lemmarium/data \
  --min-peers 1 --min-height 1
```

非创世新节点同步追平后，执行一步入席命令 `sudo lemmarium-cli bond`（Archive 节点加 `--archive`；Testnet/Mainnet 生产环境请务必采用冷热分离 `admin sign-register` → `node-bond --reg-spec`），系统将在下一个 Epoch 自动将其编入共识与判题委员会。

---

## 4. 协调方创世工具（独立二进制 `lemmarium-genesis`）

创世生成已彻底剥离出 `lemmarium-node`，由独立协调方工具 **`lemmarium-genesis`** 承担（普通节点运维者无需安装）：

### 4.1 预生成多方创世身份（Testnet / Mainnet 仪式前）

```bash
sudo lemmarium-node keygen --archive --direct-addr <YOUR_DOMAIN>:31415 --out-pub ./my-node.pub.json
```

私钥保留在 `<home>/keys/node.key.json`（`0600`），仅提交零私钥 `my-node.pub.json`。后续执行 `lemmarium-node init` 时会自动复用该密钥。

### 4.2 一键生成主网对齐的 Devnet 创世包（`lemmarium-genesis devnet`）

默认生成 **1 创世种子**（`60s` 出块、`60` 块 / 1 小时 Epoch、`export_profile = 0`、`seal_grace_blocks = 10`、`earned_bond_floor = 25 QED`，全套对齐 Mainnet；启用渐进 BFT 增强：新节点入席自动从 `1/1 → 2/2 → 2/3 → 3/4 → 4/5` 升级共识强度！），输出可直接整目录传至 Cloudflare R2 `networks/devnet/` 的 `<out>/public/`（自带 `SHA256SUMS.txt` 与零私钥）以及独立 `0600` `<out>/keys/seed-0.key.json`：

```bash
# 自动发现同级 `../lemmarium-genesis-goals/manifest.toml`，将 92 道官方创世题（210,000 QED）一并编入创世：
lemmarium-genesis devnet \
  --entrypoint devnet-n0.lemmarium.org \
  --out ./devnet-out

# 上传 R2 前一键复核 SHA256SUMS.txt、CBOR/JSON 一致性、题库 Merkle 根与防私钥泄露检查：
lemmarium-genesis verify ./devnet-out/public
```

### 4.3 正式多方零私钥仪式（Testnet / Mainnet，`lemmarium-genesis ceremony`）

Testnet 与 Mainnet 协议参数 **100% 一致**（`60s` 出块、`1,440` 块 / 24 小时 Epoch、严禁 `[devnet_overrides]`）：

```bash
lemmarium-genesis ceremony -s ./network-spec.toml -o ./genesis-public
lemmarium-genesis verify ./genesis-public
```
