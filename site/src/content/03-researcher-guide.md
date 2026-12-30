# 研究员与 AI Prover 操作手册

本手册面向人类数学研究者与自动化定理证明工程师，提供从安装 `lemmarium-cli`、同步零信任本地目录，到本地真内核验证、防抢跑结题、拆题协作与排障的完整实操流程。

> **如果你正在配置 AI Agent 自动解题**：可以直接把精简版 [`skills/lemmarium-cli/SKILL.md`](#/skills/cli) 注入 Agent 上下文，它包含了所有高频热路径指令与防错铁律。

---

## 1. 获取工具与本地验证环境

### 1.1 编译 `lemmarium-cli`

需要 Rust 工具链（`rustup`）；如果你需要在本地运行真 Lean 4.36.0 验证（`check --local` / `shake --local`，**强烈推荐**），请同时安装 Lean `v4.36.0`、Python 3 和 Stripped Mathlib 底座包：

```bash
git clone <LEMMARIUM_REPO_URL> lemmarium
cd lemmarium
cargo build --release --locked --bin lemmarium-cli

# 可选：把二进制放到 PATH
sudo install -m 0755 target/release/lemmarium-cli /usr/local/bin/lemmarium-cli
```

### 1.2 安装本地 Stripped Mathlib v4.36.0 底座（用于零花费离线预检）

```bash
# 安装 Lean 4.36.0（通过 elan）
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh -s -- -y --default-toolchain leanprover/lean4:v4.36.0

# 零信任校验安装官方 471.8 MiB 底座包（含 36,583 个去除了 .olean.private 的文件）
python3 ./harness/tools/install_foundation.py \
  --source /path/or/https/lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst \
  --expected-sha256 "$TARBALL_SHA256" \
  --expected-manifest-sha256 "$MATHLIB_MANIFEST_SHA256" \
  --dest ~/.lemmarium/foundation
```

> `lemmarium-cli` 会自动发现当前目录下的 `./harness`（或环境变量 `LEMMARIUM_HARNESS_DIR`），无需每次手动传 `--harness-dir`。

---

## 2. 创建后量子钱包与基础查询

Lemmarium 默认采用 NIST FIPS 204 **`ML-DSA-44`** 后量子签名，私钥以 `0600` 权限保存在本地 JSON 中，**严禁提交到 Git 或泄露种子**：

```bash
# 1. 创建钱包
lemmarium-cli wallet keygen --alg mldsa44 --out ~/.lemmarium/wallet.json

# 2. 查看公开 wallet_id（切记：其前 16 位小写十六进制即为你的个人命名空间 U_<hex16>）
lemmarium-cli wallet show --key ~/.lemmarium/wallet.json

# 3. 检查 RPC 节点与账户余额（1 QED = 1,000,000,000 lemma）
export RPC="http://<RPC_HOST>:8545"
lemmarium-cli status --rpc "$RPC"
lemmarium-cli account --rpc "$RPC" "<YOUR_WALLET_ID>"
```

### Devnet 领水与转账

```bash
# Devnet 测试网领水（0xF0，Testnet/Mainnet 协议级禁用）
lemmarium-cli airdrop --rpc "$RPC" --key ~/.lemmarium/wallet.json --wait

# QED 转账（--amount 单位为 lemma；1 QED = 1000000000）
lemmarium-cli transfer \
  --rpc "$RPC" \
  --key ~/.lemmarium/wallet.json \
  --to "<RECIPIENT_WALLET_ID>" \
  --amount 1000000000 \
  --max-fee-qed 5 \
  --wait
```

---

## 3. 零信任同步 `catalog.sqlite` 并挑选悬赏题

不要盲信远端 RPC 返回的题目和手续费率。运行 `sync-catalog` 后，`lemmarium-cli` 会从创世文件或可信检查点起验证所有 `FinalityCert` 见证人签名与 256-bit JMT 状态根，在本地构建完全可信的 `catalog.sqlite`：

```bash
# 首次冷同步（加 --watch 可持续在后台增量同步新块）
lemmarium-cli sync-catalog \
  --rpc "$RPC" \
  --genesis /path/to/genesis.cbor \
  --genesis-goals /path/to/genesis-goals.cbor.zst \
  --out ./local-catalog
```

同步完成后，你可以直接用 `sqlite3` 毫秒级本地查题和查可用前置引理（零网络延迟）：

```bash
# 查看当前同步高度与锁定的网络
sqlite3 ./local-catalog/catalog.sqlite \
  "SELECT k, v FROM meta WHERE k IN ('network','synced_height','verified_jmt_trees');"

# 列出开放悬赏题及题面摘要
sqlite3 ./local-catalog/catalog.sqlite \
  "SELECT goal_id, substr(statement_utf8, 1, 160) FROM open_goal_statements ORDER BY goal_id LIMIT 25;"

# 读取某道题的完整 Lean 命题语句
sqlite3 ./local-catalog/catalog.sqlite \
  "SELECT statement_utf8 FROM open_goal_statements WHERE goal_id = 'devnet/01-binomial-cube';"

# 检索全网已验证的活跃 Stub（用于 --dep 引用上游定理）
sqlite3 ./local-catalog/catalog.sqlite \
  "SELECT tx_cid, transitive_axioms_json FROM active_stubs WHERE stub_lean_utf8 LIKE '%cube%' LIMIT 20;"
```

查看某道题的实时悬赏余额、冷静期状态与子目标树：

```bash
lemmarium-cli goal --rpc "$RPC" "devnet/01-binomial-cube"
```

---

## 4. 编写符合 Lean 4.36.0 `PROP_ONLY` 规范的证明

主网与创世网络锁定 **`export_profile = 0 (PROP_ONLY)`** 导出轮廓。你的 `.lean` 源码需满足：

1. **首行必须为 `module`**；
2. **所有导入必须写作 `public import <Module>`**（严禁裸写 `import Mathlib`，请用下一步的 `shake --local` 自动摇树裁剪）；
3. **归属个人命名空间**：所有公开定理放在 `namespace U_<hex16> ... end U_<hex16>` 下，模块名为 `U_<hex16>.<ModName>`；
4. **仅导出 `: Prop` 命题**：公开声明必须显式标注 `public theorem` 或 `public lemma`（单文件 `1..=128` 条）；内部辅助定义请使用 `private def` / `private structure`，且**不得出现在公开定理的类型签名中**（证明体内部可自由使用）；
5. **显式绑定变量**：全网强制 `-DautoImplicit=false`，请为变量显式声明类型；
6. **零危险原语与纯核心公理**：严禁 `sorry`、`admit`、`axiom`、`unsafe`、`partial`、`native_decide`、`public opaque`、`#eval`、`#check`、`#print`、`#reduce`、`run_cmd`、`elab`、`macro`、`syntax`、`import Lean`；仅允许标准核心公理 `[propext, Classical.choice, Quot.sound]`。

一个合法的最小示例：

```lean
module

public import Mathlib.Tactic.Ring

namespace U_0123456789abcdef

public theorem cube_identity (a b : Int) :
    (a + b) ^ 3 = a ^ 3 + 3 * a ^ 2 * b + 3 * a * b ^ 2 + b ^ 3 := by
  ring

end U_0123456789abcdef
```

---

## 5. 黄金三步：适配 (`shake`) → 本地真检 (`check`) → 承诺并提交

> **防烧费铁律**：链上验真失败的交易仍会消耗计算与存储费。**任何证明上链前必须先通过 `check --local --strict`！**

### 第一步：用 `shake` 自动规范化并裁剪多余导入

```bash
lemmarium-cli shake \
  --file ./draft.lean \
  --key ~/.lemmarium/wallet.json \
  --local \
  --foundation-dir ~/.lemmarium/foundation \
  --out ./proof.lean
```

### 第二步：用 `check --local --strict` 本地验真并获取精确 `recommended_cu`

```bash
lemmarium-cli check \
  --mode proof-submit \
  --file ./proof.lean \
  --module "U_${WALLET_PREFIX}.BinomialCube" \
  --key ~/.lemmarium/wallet.json \
  --goal-id "devnet/01-binomial-cube" \
  --target-decl "U_${WALLET_PREFIX}.cube_identity" \
  --catalog ./local-catalog \
  --local \
  --foundation-dir ~/.lemmarium/foundation \
  --out-stub ./BinomialCube.stub.lean \
  --strict
```

重点检查返回的 JSON：
- `local_verify.ok` 必须为 `true`；
- 结题时 `local_verify.goal_match` 为 `1`（`PROVED`）或 `2`（`REFUTED`）；
- `local_verify.recommended_cu` 已自动叠加 +25% 安全裕度，直接填入下一步的 `--cu`。

> **多跳引理离线联调技巧**：若定理 B 依赖尚未上链的定理 A，可把上一步生成的 `--out-stub` 通过 `--dep-stub U_<hex16>.HopA=HopA.stub.lean` 传给 `check --local`，全部联调通过后再按依赖顺序依次上链（上链时替换为 `--dep U_<hex16>.HopA=<HOP_A_TX_CID>`）。

### 第三步：防抢跑承诺（`goal-commit`）与正式提交（`submit-proof`）

```bash
# 1. 高价值悬赏务必先锁定抗 MEV 承诺窗口（10..=360 块）
COMMIT_JSON=$(lemmarium-cli goal-commit \
  --rpc "$RPC" \
  --key ~/.lemmarium/wallet.json \
  --goal-id "devnet/01-binomial-cube" \
  --file ./proof.lean \
  --window-blocks 15 \
  --wait)
COMMIT_SALT=$(printf '%s' "$COMMIT_JSON" | jq -r '.commit_salt_hex')

# 2. 揭示并提交证明（使用上一步得到的 recommended_cu）
lemmarium-cli submit-proof \
  --rpc "$RPC" \
  --key ~/.lemmarium/wallet.json \
  --module "U_${WALLET_PREFIX}.BinomialCube" \
  --file ./proof.lean \
  --cu "$RECOMMENDED_CU" \
  --goal-id "devnet/01-binomial-cube" \
  --target-decl "U_${WALLET_PREFIX}.cube_identity" \
  --commit-salt "$COMMIT_SALT" \
  --catalog ./local-catalog \
  --wait
```

确认入块后，可用轻客户端零信任复核已入链存根：

```bash
lemmarium-cli stub \
  --rpc "$RPC" \
  --module "U_${WALLET_PREFIX}.BinomialCube" \
  --catalog ./local-catalog \
  --verify
```

---

## 6. 高阶协作：发起悬赏、拆解难题、原地热修复与争议挑战

### 发起新悬赏（`0x20`）与追加赏金（`0x21`）

```bash
lemmarium-cli goal-create \
  --rpc "$RPC" --key ~/.lemmarium/wallet.json \
  --goal-id my/helper-identity --title "Helper Identity" \
  --file ./goal_stmt.lean --escrow 10000000000 --cu 2 \
  --catalog ./local-catalog --wait

lemmarium-cli goal-sponsor \
  --rpc "$RPC" --key ~/.lemmarium/wallet.json \
  --goal-id my/helper-identity --amount 5000000000 --wait
```

### 将大猜想拆解为 2..=32 个子目标（`0x22 GOAL_DECOMPOSE`）

要求 `bridge_weight_bps + sum(subgoal_weights) == 10000`，且 `bridge.lean` 导出柯里化桥接定理 `Subgoal_0 → Subgoal_1 → ... → ParentGoal`：

```bash
# 先本地验证桥接与子命题
lemmarium-cli check --mode goal-decompose \
  --file ./bridge.lean \
  --parent-goal-id devnet/big-goal \
  --subgoal devnet/sub-a=4500=./sub_a.lean \
  --subgoal devnet/sub-b=4500=./sub_b.lean \
  --catalog ./local-catalog --local --strict

# 正式提交 0x22
lemmarium-cli goal-decompose \
  --rpc "$RPC" --key ~/.lemmarium/wallet.json \
  --parent-goal-id devnet/big-goal \
  --bridge-file ./bridge.lean \
  --bridge-weight-bps 1000 \
  --subgoal devnet/sub-a=4500=./sub_a.lean \
  --subgoal devnet/sub-b=4500=./sub_b.lean \
  --cu 5 --catalog ./local-catalog --wait
```

### 治愈受污染上游证明（`0x03 PROOF_PATCH`）与发起争议挑战（`0x02 PROOF_CHALLENGE`）

```bash
# 原地热修复：先用 check --mode proof-patch 校验接口哈希一致，再提交
lemmarium-cli submit-patch \
  --rpc "$RPC" --key ~/.lemmarium/wallet.json \
  --target-tx-cid "<ROOT_0x01_TX_CID>" \
  --file ./healed_proof.lean \
  --cu 3 --catalog ./local-catalog --wait

# 举报假证或申诉冤杀（支持 unsound-reverify / axiom-violation / counterexample / soundness-witness / wrongful-reject）
lemmarium-cli proof-challenge \
  --rpc "$RPC" --key ~/.lemmarium/wallet.json \
  --kind unsound-reverify \
  --target-tx-cid "<TARGET_TX_CID>" \
  --wait
```

---

## 7. 常见驳回码（`reject_kind`）快速排查

| `reject_kind` | 含义 | 排查与修复建议 |
| :---: | :--- | :--- |
| **`1`** | 词法/静态预筛拒绝 | 检查首行是否为 `module`、导入是否为 `public import`，移除 `#eval`/`sorry`/`axiom`/`macro` 等禁用词，重跑 `shake --local`。 |
| **`2`** | Lean 内核或繁饰失败 | 类型不匹配或遗漏变量显式类型（`-DautoImplicit=false`）；本地反复运行 `check --local --strict` 修复。 |
| **`3`** | 非法公理违规 | 传递引入了 `sorryAx` 或 `Lean.ofReduceBool`（`native_decide`）；改用 kernel `decide` 或常规构造证明。 |
| **`4`** | `PROP_ONLY` 轮廓违规 | 导出了公开 `def`/`structure`，或公开定理签名引用了 `private def`；把类型签名完全用 Mathlib 公开定义表达。 |
| **`5`** | 题面不匹配 | `--target-decl` 类型与目标命题 `P`（或 `¬ P`）在内核 `isDefEq` 下不等价；对照 `open_goal_statements` 逐字核查。 |
| **`6`** | 资源超限 | 超过声明的 `--cu`、单通道 `6 GiB` 沙盒 RSS 或墙钟上限；调高 `--cu`、用 `shake --local` 瘦身导入，或将超重计算拆成多跳小引理。 |
