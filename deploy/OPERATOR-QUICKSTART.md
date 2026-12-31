# Lemmarium Node Operator Quickstart (`x86_64` Linux / WSL2)

> **认证运行环境 (`SPEC-02 §2.2.1`)**：所有参与共识判题（Checker）的验证节点必须运行在 **`x86_64-unknown-linux-gnu`**（推荐 **Ubuntu 26.04 LTS KVM 虚拟机或 WSL2 x86_64 Linux + `systemd=true`**）。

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

发布方已将 Stripped Mathlib v4.36.0（零 `.olean.private`）与 `Lemmarium.*.olean` 托管至官方 R2 镜像 `https://r2.lemmarium.org/mathlib/v4.36.0/`；节点运营者只需一行命令即可自动下载并完成双 SHA-256 + 36,583 文件 Merkle 根零信任原子安装（离线安装可加 `--source /local/file.tar.zst`）：

```bash
python3 /opt/lemmarium/harness/tools/install_foundation.py --dest /var/lib/lemmarium/foundation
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
  --direct-addr <YOUR_DOMAIN_OR_IP>:31415 \
  --out-pub ./my-node.pub.json
```

私钥仅保存在本地 `<data_dir>/keys/node.key.json`（权限 `0600`），`my-node.pub.json` **不含任何私钥种子**，可安全发给创世协调方。

### 3.2 协调方编译创世包 (`init-devnet` / `init-network`)

快速起网（1 行生成 4 节点创世、`bootstrap.toml` 单域名入口 + `r2.lemmarium.org` 镜像 + `devnet.lemmarium.org` RPC 与分离的 `keys/` 私钥，无需手写 TOML 或传 `--manifest`）：

```bash
lemmarium-node init-devnet \
  --entrypoint seed0.devnet.lemmarium.org \
  --goals-dir ./deploy/devnet/goals
```

多方零私钥仪式（Testnet / Mainnet 通用，读取 `./network-spec.toml` 输出 `./genesis`）：

```bash
lemmarium-node init-network
# 若在 Devnet 用 TOML 并自动生密钥：lemmarium-node init-network -g
```

产物包含：`genesis.cbor`、`genesis.json`、`genesis-goals.cbor.zst`、`bootstrap.toml`、`network-manifest.json`（含全量 SHA-256 摘要，并自动反向通过解码器复验一致性）。

---

## 4. 一键部署 `systemd` 守护进程与健康巡检

### 一键脚本部署

```bash
# 非 root / WSL2 用户模式（默认；省略 --foundation-tarball 自动从 https://r2.lemmarium.org/mathlib/v4.36.0/ 拉取校验）
bash deploy/scripts/install_node.sh \
  --mode user \
  --network devnet \
  --node-bin ./target/release/lemmarium-node \
  --harness-dir ./harness \
  --bench

# 生产服务器 root 系统服务模式（自动创建 lemmarium 系统用户 + /etc/lemmarium/node.env + 自动校验安装 R2 底座）
sudo bash deploy/scripts/install_node.sh \
  --mode system \
  --network devnet \
  --node-bin ./target/release/lemmarium-node \
  --harness-dir ./harness \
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
  --rpc-url http://127.0.0.1:31416 \
  --data-dir /var/lib/lemmarium/data \
  --min-peers 1 \
  --min-height 1
```

### 同步追平后的非创世节点注册

非创世新节点待区块高度追平后，执行一步入席命令 `sudo lemmarium-cli bond`（归档节点加 `--archive`；`lemmarium-cli` 默认连当前激活网络 RPC——Devnet 默认 `https://devnet.lemmarium.org`，如连本机节点可执行 `lemmarium-cli network local` 或传 `--rpc http://127.0.0.1:31416`），系统将在下一个 Epoch 自动将其编入共识与判题委员会。
