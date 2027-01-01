# AI Agent Skills 接入指南

为了让 AI 编程助手、自主定理证明 Agent 与运维 Copilot 都能在**最少 Token 消耗、零命令幻觉**的前提下安全操作 Lemmarium，仓库根目录 [`skills/`](skills/README.md) 提供了两套按职责彻底解耦的模块化技能文件（`SKILL.md`）。

---

## 两套技能的分工

| Skill 名称 | 适用 Agent 类型 | 热路径覆盖（开箱即复制执行） | 在线浏览与复制 |
| :--- | :--- | :--- | :--- |
| **`lemmarium-cli`** | 数学研究员 / AI 定理证明 Agent / 钱包脚本 | ML-DSA-44 钱包与转账、零信任 `catalog.sqlite` 同步与 SQL 查题、`PROP_ONLY` 写法约束、`shake`、`check --local --strict`、`goal-commit`、`submit-proof`、驳回码速修 | [查看并一键复制 `lemmarium-cli/SKILL.md`](#/skills/cli) |
| **`lemmarium-operator`** | 服务器部署 / DevOps / 节点运维 Agent | 8 GiB 服务器与 6 GiB 单通道沙盒体检（`doctor --bench`）、471.8 MiB 底座安装、`systemd` 启动、冷热分离 `0x11 NODE_BOND`、优雅退网、零停机换机迁移两套 SOP | [查看并一键复制 `lemmarium-operator/SKILL.md`](#/skills/operator) |

---

## 设计原则：四层渐进加载（`Skill → Doc → Spec → Source`）

为了兼顾人类读者（简洁操作手册）与 AI Agent（低 Token 精准执行），整个文档体系按四层严格分层：

```text
Skill (SKILL.md 高频热路径与铁律) ──▶ Doc (本站简明操作手册) ──▶ Spec (SPEC-01..05 权威规范) ──▶ Source (Rust / Lean 源码)
```

1. **热路径自包含（90% 高频动作直接照抄执行）**：不让 Agent 每次查半天代码才知道 `--catalog`、`--local --strict`、`admin sign-register` 怎么拼，所有核心命令与参数均与 Rust `clap` 源码 100% 对齐。
2. **铁律置顶（Hard Rules First）**：把最容易烧费或导致灾难的红线放在文件最顶部（例如“严禁未经 `check --local --strict` 直接上链”、“严禁两台机器共用同一份 `node.key.json` 触发双签罚没”、“严禁在公网验证节点存放 `wallet.json` 私钥”）。
3. **冷路径仅留索引指针**：像独立协调方创世工具（`lemmarium-genesis devnet` / `ceremony` / `verify`）、Layer-3 社会恢复（`recovery.toml`）、复杂 16 层拆题或争议挑战等低频动作，只在末尾给出一行精准文件路径或 `--help` 入口，既保持上下文极度紧凑，又不丢失能力边界。

---

## 如何挂载到常见 Agent 平台

### Claude Code / Cursor / Codex / OpenClaw

将仓库中的技能目录复制或软链接到项目级或全局技能目录：

```bash
# 项目级挂载（仅当前工作区生效）
mkdir -p .claude/skills
cp -r /path/to/lemmarium/skills/lemmarium-cli .claude/skills/
cp -r /path/to/lemmarium/skills/lemmarium-operator .claude/skills/

# 全局挂载（所有会话均可按需自动激活）
mkdir -p ~/.claude/skills
cp -r /path/to/lemmarium/skills/lemmarium-cli ~/.claude/skills/
cp -r /path/to/lemmarium/skills/lemmarium-operator ~/.claude/skills/
```

### 通用 API / 自定义 Agent 框架

直接点击左侧菜单进入：
- [`lemmarium-cli` Skill 原文](#/skills/cli)
- [`lemmarium-operator` Skill 原文](#/skills/operator)

使用页面右上角的 **“复制完整 SKILL.md”** 按钮，即可把带 YAML Frontmatter 的原始 Markdown 粘贴到你的系统提示词或工具库中。本网站直接实时挂载仓库里的真实 `skills/*/SKILL.md` 源文件，与代码库保持严格单一事实来源。
