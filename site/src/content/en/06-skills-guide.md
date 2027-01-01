# AI Agent Skills Integration Guide

To let coding assistants, autonomous theorem-proving agents, and DevOps copilots operate Lemmarium safely with **minimal token overhead and zero command hallucination**, the repository's [`skills/`](skills/README.md) directory ships two strictly decoupled modular skill files (`SKILL.md`).

---

## Division of Responsibilities

| Skill Name | Target Agent Type | Hot-Path Coverage (Copy-Paste Ready) | Browse & Copy |
| :--- | :--- | :--- | :--- |
| **`lemmarium-cli`** | Mathematician / AI Theorem Prover / Wallet Script | ML-DSA-44 wallets & transfers, trustless `catalog.sqlite` sync & SQL lookup, `PROP_ONLY` authoring rules, `shake`, `check --local --strict`, `goal-commit`, `submit-proof`, rejection-code fixes | [View & Copy `lemmarium-cli/SKILL.md`](#/skills/cli) |
| **`lemmarium-operator`** | Server Deployment / DevOps / Validator Ops Agent | 8 GiB server & 6 GiB single-lane sandbox checks (`doctor --bench`), `471.8 MiB` foundation install, `systemd` launch, hot/cold `0x11 NODE_BOND`, graceful leave, two migration SOPs | [View & Copy `lemmarium-operator/SKILL.md`](#/skills/operator) |

---

## Design Principle: Four-Layer Progressive Disclosure (`Skill → Doc → Spec → Source`)

To serve both human readers (concise operator manuals) and AI agents (low-token exact execution), the documentation architecture is strictly layered:

```text
Skill (SKILL.md hot paths & hard rules) ──▶ Doc (concise manuals on this site) ──▶ Spec (SPEC-01..05 normative specs) ──▶ Source (Rust / Lean code)
```

1. **Self-Contained Hot Paths (90% of Frequent Actions Ready Verbatim)**: Agents never need to crawl source code to piece together `--catalog`, `--local --strict`, or `admin sign-register`—every command and flag is 100% aligned with the Rust `clap` definitions.
2. **Hard Rules First**: Fee-burning and slash-inducing red lines sit right at the top (e.g., never submit without passing `check --local --strict`, never run two hosts with the same `node.key.json`, never upload `wallet.json` private keys to a public validator).
3. **Cold Paths as Compact Pointers**: Rare workflows such as coordinator genesis tools (`lemmarium-genesis devnet` / `ceremony` / `verify`), Layer-3 social recovery (`recovery.toml`), 16-level goal decomposition, or dispute challenges stay as single-line pointers at the bottom, keeping context ultra-compact without losing capability reach.

---

## Mounting into Popular Agent Platforms

### Claude Code / Cursor / Codex / OpenClaw

Copy or symlink the skill directories into your project-level or global skills folder:

```bash
# Project-level mount (active in the current workspace)
mkdir -p .claude/skills
cp -r /path/to/lemmarium/skills/lemmarium-cli .claude/skills/
cp -r /path/to/lemmarium/skills/lemmarium-operator .claude/skills/

# Global mount (auto-activated on demand across sessions)
mkdir -p ~/.claude/skills
cp -r /path/to/lemmarium/skills/lemmarium-cli ~/.claude/skills/
cp -r /path/to/lemmarium/skills/lemmarium-operator ~/.claude/skills/
```

### Generic APIs & Custom Agent Frameworks

Open either skill page from the sidebar:
- [`lemmarium-cli` Skill Source](#/skills/cli)
- [`lemmarium-operator` Skill Source](#/skills/operator)

Click **"Copy Full SKILL.md"** in the top-right toolbar to copy the exact raw Markdown (including YAML frontmatter) into your system prompt or tool registry. This site mounts the live `skills/*/SKILL.md` files straight from the repository as a single source of truth.
