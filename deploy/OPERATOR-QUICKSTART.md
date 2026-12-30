# Lemmarium Node Operator Quickstart (`x86_64` Linux / WSL2)

> **认证运行环境 (`SPEC-02 §2.2.1`)**：所有参与共识判题（Checker）的验证节点必须运行在 **`x86_64-unknown-linux-gnu`**（推荐 Ubuntu 22.04/24.04 LTS、Debian 12/13，或 Windows 上的 WSL2 x86_64 Linux + `systemd=true`）。

---

## 0. 硬件配置参考

| 角色 / 阶段 | CPU (`x86_64` 高单核 IPC) | 内存 (RAM) | 磁盘 (NVMe SSD) | 备注 |
| :--- | :--- | :--- | :--- | :--- |
| **早期 Devnet (轻负载)** | 2–4 核 | 8 GiB | 30 GiB+ | 单沙箱串行上限 `MemoryMax=6G`（默认 `--verify-lanes 1`） |
| **生产热节点 (Hot)** | 4–8 核 | 8–16 GiB (底线 8 GiB) | 100 GiB+ | 含 `bwrap + lmr-seccomp-v1 + cgroup v2`；16+ GiB 可开多通道 |
| **生产归档节点 (Archive DA)** | 4–8 核 | 8–16 GiB (推荐 16 GiB) | 250 GiB–1 TB+ | 永久保存源文本 Sector 与 DA 证明；若同机跑 `lemmascan` 建议 16 GiB |

安装系统依赖（Ubuntu / Debian）：

```bash
sudo apt-get update && sudo apt-get install -y bubblewrap zstd python3 curl
```

> **WSL2 用户注意**：请在 `/etc/wsl.conf` 启用 `[boot]\nsystemd=true` 后在 PowerShell 执行 `wsl --shutdown` 重启，以开启 `cgroup v2` 与 `systemd-run --user --scope`。

---

## 1. 安装 Stripped Mathlib v4.36.0 底座包（零信任原子校验）

发布方通过 `tools/package_foundation.py` 打包 Stripped Mathlib（零 `.olean.private`）与 `Lemmarium.*.olean`；节点运营者只需下载 `.tar.zst` 并校验安装：

```bash
python3 /opt/lemmarium/harness/tools/install_foundation.py \
  --source /path/or/https/lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst \
  --expected-sha256 <TARBALL_SHA256> \
  --expected-manifest-sha256 <MATHLIB_MANIFEST_SHA256> \
  --dest /var/lib/lemmarium/foundation
```

后续随时可复验完整性：

```bash
python3 /opt/lemmarium/harness/tools/install_foundation.py \
  --verify-only --dest /var/lib/lemmarium/foundation
```

---

## 2. 运行节点环境体检与单核基准 (`lemmarium-node doctor`)

在正式并网前，执行全链路自检（核查 CPU/RAM/磁盘、512 MiB `RLIMIT_STACK`、`bwrap + lmr-seccomp-v1`、`cgroup v2`、Lean 4.36.0、Stripped Mathlib、`Lemmarium.*.olean` 哈希及真实 Lean 沙箱验真 + 单核 `ms/CU` 标定）：

```bash
lemmarium-node doctor \
  --network devnet \
  --data-dir /var/lib/lemmarium/data \
  --harness-dir /opt/lemmarium/harness \
  --foundation-dir /var/lib/lemmarium/foundation \
  --bench
```

> 判定基准：`SPEC-02 §2.2` 单核实测需满足 `<= 2,449 ms/CU`（目标基线 `2,041 ms/CU`）。所有检查显示 `Result: READY` 即可并网。

---

## 3. 生成节点身份密钥 & 创世仪式（或多方并网）

### 3.1 每个运营者在本地生成 `0600` 密钥并仅导出公钥描述

```bash
lemmarium-node keygen \
  --data-dir /var/lib/lemmarium/data \
  --alg mldsa44 \
  --archive \
  --direct-addr <YOUR_PUBLIC_IP>:9000 \
  --out-pub ./my-node.pub.json
```

私钥仅保存在本地 `<data_dir>/keys/node.key.json`（权限 `0600`），`my-node.pub.json` **不含任何私钥种子**，可安全发给创世协调方。

### 3.2 协调方编译创世包 (`init-network`)

将各运营者的 `*.pub.json` 与 `foundation-manifest.json` 写入网络配置 TOML（模板见 [devnet-4node-template.toml](./devnet/devnet-4node-template.toml)），运行：

```bash
# 多方零私钥仪式（Devnet / Testnet / Mainnet 通用）
lemmarium-node init-network \
  --spec ./network-spec.toml \
  --out ./network-bundle

# 本地快速拉起 4 节点 Devnet（自动生成 CSPRNG 0600 密钥；Mainnet 强制禁用 --generate-keys）
lemmarium-node init-network \
  --spec deploy/devnet/devnet-4node-template.toml \
  --out ./devnet-bundle \
  --generate-keys
```

产物包含：`genesis.cbor`、`genesis.json`、`genesis-goals.cbor.zst`、`bootstrap.toml`、`network-manifest.json`（含全量 SHA-256 摘要，并自动反向通过解码器复验一致性）。

---

## 4. 一键部署 `systemd` 守护进程与健康巡检

### 一键脚本部署

```bash
# 非 root / WSL2 用户模式（默认）
bash deploy/scripts/install_node.sh \
  --mode user \
  --network devnet \
  --node-bin ./target/release/lemmarium-node \
  --harness-dir ./harness \
  --foundation-tarball ./lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst \
  --bench

# 生产服务器 root 系统服务模式（自动创建 lemmarium 系统用户 + /etc/lemmarium/node.env）
sudo bash deploy/scripts/install_node.sh \
  --mode system \
  --network devnet \
  --node-bin ./target/release/lemmarium-node \
  --harness-dir ./harness \
  --foundation-tarball ./lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst \
  --archive
```

将创世包复制到配置目录（`/etc/lemmarium/` 或 `~/.config/lemmarium/`），按需编辑 `node.env` 后启动：

```bash
# 系统模式
sudo systemctl enable --now lemmarium-node
sudo journalctl -u lemmarium-node -f

# 用户模式 (WSL2 / rootless)
systemctl --user enable --now lemmarium-node
journalctl --user -u lemmarium-node -f
```

### 探针健康检查（可接入 cron / Prometheus / 告警）

```bash
bash deploy/scripts/healthcheck.sh \
  --rpc-url http://127.0.0.1:8545 \
  --data-dir /var/lib/lemmarium/data \
  --min-peers 1 \
  --min-height 1
```

### 同步追平后的非创世节点注册

非创世新节点需待区块高度追平（`healthcheck.sh` 高度同步至网络最新高度）后，通过 `lemmarium-cli` 提交链上质押注册（`0x10 NODE_REGISTER` / `node-bond`），系统在下一个 Epoch 自动将其编入共识与判题委员会。
