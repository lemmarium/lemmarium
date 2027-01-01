# Lemmarium Agent Skills (`skills/`)

Modular, token-efficient operational playbooks (`SKILL.md`) for AI coding/proving agents and DevOps copilots working with Lemmarium (`v1.0.0-rc.17`).

## Available Skills

| Skill | Audience | Hot-Path Scope |
| :--- | :--- | :--- |
| **[`lemmarium-cli`](lemmarium-cli/SKILL.md)** | Researchers, Wallet Users & Autonomous Lean 4.36.0 Provers | Built-in `network` profiles (`devnet` default `https://devnet-api.lemmarium.org`, `mainnet` `https://mainnet-api.lemmarium.org`, `testnet` `https://testnet-api.lemmarium.org`, `local`), ML-DSA-44 wallet (`wallet new`/`balance`/`faucet`/`send`), zero-trust `catalog.sqlite` sync & SQL queries, `PROP_ONLY` Lean rules, `shake`, `check --local --strict`, anti-MEV `goal-commit`, `submit-proof`, reject triage |
| **[`lemmarium-operator`](lemmarium-operator/SKILL.md)** | Validator & Archive DA Node Operators | Ubuntu 26.04 LTS `x86_64` shared runtime (`install-node.sh` → `/opt/lemmarium/{lean,harness,foundation}`), clean 3-folder `<home>` initialization (`lemmarium-node init`), `doctor --bench`, `31415–31418` direct-path P2P/RPC ports, `bond` & hot-cold `0x11 NODE_BOND`, `admin leave`, zero-downtime server migration |

## Loading Into Your Agent Harness

Copy or symlink either skill directory into your agent's skills path:

- **Claude Code / Codex / Cursor / OpenClaw**: copy `skills/lemmarium-cli` and/or `skills/lemmarium-operator` into `.claude/skills/` (project) or `~/.claude/skills/` (global).
- **Direct Prompt Context**: pass the relevant `SKILL.md` file directly as system/project context — each skill keeps hot-path commands self-contained and points to source files & `specs/` only for cold-path edge cases.

> **Human-readable handbooks & whitepaper**: see [`site/`](../site/) (GitHub Pages docs) and [`docs/WHITEPAPER.md`](../docs/WHITEPAPER.md).
