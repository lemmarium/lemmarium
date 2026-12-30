# Lemmarium 研究员与 AI Agent 快速上手指南 (`SPEC-05`)

本指南面向使用 Lean 4.36.0 + Mathlib 的数学研究员与自动化定理证明 AI Agent，介绍如何**零浪费手续费**地完成「同步目录 → 选定悬赏题 → 本地适配与预检 → 上链提交 → 轻客户端验真领奖」。

---

## 1. 创建钱包与领水（Devnet）

```bash
# 生成后量子 ML-DSA-44 钱包（0600 权限，切勿提交到 Git）
lemmarium-cli wallet keygen --alg mldsa44 --out ~/.lemmarium/wallet.json
lemmarium-cli wallet show --key ~/.lemmarium/wallet.json

# Devnet 领取测试 QED（Mainnet/Testnet 禁用）
lemmarium-cli airdrop --rpc http://<RPC_HOST>:8545 --key ~/.lemmarium/wallet.json --wait
```

记下你的 `wallet_id` 前 16 位十六进制字符 `<hex16>`——你的个人模块命名空间为 **`U_<hex16>.*`**，只有你本人能向该命名空间发布证明模块，避免命名冲突与抢注。

---

## 2. 零信任同步全网开放悬赏与已验证 Stub 目录（强烈推荐先做！）

在正式写证明前，把链上开放 Goal 与活跃 Stub 同步到本地 `catalog.sqlite`（全程校验 `FinalityCert` 法定人数与 256-bit JMT 状态根）：

```bash
# 首次冷启动并追平至最新块高（追加 --watch 可常驻后台增量同步）
lemmarium-cli sync-catalog \
  --rpc http://<RPC_HOST>:8545 \
  --genesis /path/to/genesis.cbor \
  --genesis-goals /path/to/genesis-goals.cbor.zst \
  --out ./local-catalog
```

同步后，`--catalog ./local-catalog` 可直接供 `check --local`、`submit-proof`、`stub --verify` 离线查找上游依赖 Stub、开放 Goal 题面并交叉校验手续费锚定（防止恶意 RPC 虚报费率）。

---

## 3. 将外部 Lean 4 / Mathlib 文件一键适配为 Lemmarium 格式 (`shake`)

Lemmarium 使用 Lean 4.36.0 `module` 系统（`SPEC-02`）：首行必须为 `module`，导入使用 `public import`，导出定理必须标 `public theorem` / `public lemma`，且禁用 `sorry` / `axiom` / `native_decide` / `#eval` 等逃逸命令。

```bash
# 1) 纯静态快速适配（跨平台，自动补 module / public import / public theorem / 个人命名空间）
lemmarium-cli shake \
  --file ./raw_proof.lean \
  --key ~/.lemmarium/wallet.json \
  --out ./proof.lean

# 2) 真 Lean 4.36.0 摇树精简（自动把裸 `import Mathlib` 展开并裁剪所有无用 import）
lemmarium-cli shake \
  --file ./raw_proof.lean \
  --key ~/.lemmarium/wallet.json \
  --local \
  --harness-dir /path/to/lemmarium-harness \
  --foundation-dir /path/to/foundation \
  --out ./proof.lean
```

---

## 4. 上链前本地体检、真内核验真与精确 CU 估算 (`check --local`)

**铁律：任何证明上链前务必先跑 `check --local`！** 可直接获得准确 `heartbeats_raw`、`recommended_cu`（含 +25% 安全裕度）、`stub_bytes`、`goal_match` 与报错行号，避免上链试错白烧 QED：

```bash
# 校验 0x01 证明 + 结题匹配 + 导出本地 Stub.lean（供下游多跳证明通过 --dep-stub 离线联调！）
lemmarium-cli check \
  --mode proof-submit \
  --file ./proof.lean \
  --module U_<hex16>.BinomialCube \
  --key ~/.lemmarium/wallet.json \
  --goal-id devnet/01-binomial-cube \
  --target-decl U_<hex16>.cube_identity \
  --catalog ./local-catalog \
  --local \
  --harness-dir /path/to/lemmarium-harness \
  --foundation-dir /path/to/foundation \
  --out-stub ./BinomialCube.stub.lean \
  --strict
```

输出 JSON 中重点查看：
- `local_verify.ok == true` 且 `local_verify.goal_match == 1`（`PROVED`）或 `2`（`REFUTED`）
- `local_verify.recommended_cu`：直接填给下一步的 `--cu`

---

## 5. 全生命周期链上交互命令速查

### 5.1 提交证明 / 结题领赏 (`0x01 PROOF_SUBMIT`)
> **高额悬赏防抢跑 (`0x23 GOAL_COMMIT`)**：对于大额悬赏题，先跑 `goal-commit` 锁定优先揭示窗口，拿到 `commit_salt_hex` 后再带 `--commit-salt` 提交 `submit-proof`。

```bash
# （可选，大额悬赏防 MEV 抢跑）
lemmarium-cli goal-commit \
  --rpc http://<RPC_HOST>:8545 --key ~/.lemmarium/wallet.json \
  --goal-id devnet/01-binomial-cube --file ./proof.lean --window-blocks 10 --wait

# 提交证明（可同时引用上游已确认模块 --dep ModName=<TX_CID>）
lemmarium-cli submit-proof \
  --rpc http://<RPC_HOST>:8545 --key ~/.lemmarium/wallet.json \
  --module U_<hex16>.BinomialCube \
  --file ./proof.lean \
  --cu 2 \
  --goal-id devnet/01-binomial-cube \
  --target-decl U_<hex16>.cube_identity \
  --catalog ./local-catalog \
  --wait
```

### 5.2 发起新数学悬赏 (`0x20 GOAL_CREATE`) 与追加赏金 (`0x21 GOAL_SPONSOR`)

```bash
lemmarium-cli goal-create \
  --rpc http://<RPC_HOST>:8545 --key ~/.lemmarium/wallet.json \
  --goal-id my/fermat-lemma --title "Helper Identity" \
  --file ./goal_stmt.lean --escrow 10000000000 --cu 2 --catalog ./local-catalog --wait

lemmarium-cli goal-sponsor \
  --rpc http://<RPC_HOST>:8545 --key ~/.lemmarium/wallet.json \
  --goal-id my/fermat-lemma --amount 5000000000 --wait
```

### 5.3 拆解难题为子目标 + 桥接定理 (`0x22 GOAL_DECOMPOSE`)
> 权重之和必须严格等于 **`10,000 bps`**（`bridge_weight_bps + sum(subgoal_weights) == 10000`），且需 2..=32 个子目标。桥接文件需导出 `public theorem Bridge : Subgoal_0 → Subgoal_1 → ... → ParentGoal`。

```bash
# 先本地校验拆解桥接（无需上链）
lemmarium-cli check --mode goal-decompose \
  --file ./bridge.lean \
  --parent-goal-id devnet/big-goal \
  --subgoal devnet/sub-a=4500=./sub_a.lean \
  --subgoal devnet/sub-b=4500=./sub_b.lean \
  --catalog ./local-catalog --local --strict

# 正式上链提交 0x22
lemmarium-cli goal-decompose \
  --rpc http://<RPC_HOST>:8545 --key ~/.lemmarium/wallet.json \
  --parent-goal-id devnet/big-goal \
  --bridge-file ./bridge.lean \
  --bridge-weight-bps 1000 \
  --subgoal devnet/sub-a=4500=./sub_a.lean \
  --subgoal devnet/sub-b=4500=./sub_b.lean \
  --cu 5 --catalog ./local-catalog --wait
```

### 5.4 纯证明热修复 (`0x03 PROOF_PATCH`)
当某个 `0x01` 证明因上游失效进入 `TAINTED` / `REVOKED_UNSOUND` 状态时，任何人都可以提交保持相同 `exported_decls_hash` 的替换证明瞬间治愈整棵下游 DAG：

```bash
lemmarium-cli submit-patch \
  --rpc http://<RPC_HOST>:8545 --key ~/.lemmarium/wallet.json \
  --target-tx-cid <ROOT_0x01_TX_CID> \
  --file ./healed_proof.lean \
  --cu 3 --catalog ./local-catalog --wait
```

### 5.5 发起质押争议挑战 (`0x02 PROOF_CHALLENGE`)
支持 5 类挑战：`unsound-reverify` (1)、`axiom-violation` (2)、`counterexample` (3, 1 份证据)、`soundness-witness` (4, 1 份证据)、`wrongful-reject` (5, 1..=33 份证据)：

```bash
lemmarium-cli proof-challenge \
  --rpc http://<RPC_HOST>:8545 --key ~/.lemmarium/wallet.json \
  --kind unsound-reverify \
  --target-tx-cid <TARGET_TX_CID> \
  --wait
```

### 5.6 轻客户端零信任 JMT 存根验真 (`stub --verify`)

```bash
lemmarium-cli stub \
  --rpc http://<RPC_HOST>:8545 \
  --module U_<hex16>.BinomialCube \
  --catalog ./local-catalog \
  --verify
```
