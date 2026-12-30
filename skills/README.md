# Lemmarium Agent Skills (`skills/`)

Modular, token-efficient operational playbooks (`SKILL.md`) for AI coding/proving agents and DevOps copilots working with Lemmarium (`v1.0.0-rc17`).

## Available Skills

| Skill | Audience | Hot-Path Scope |
| :--- | :--- | :--- |
| **[`lemmarium-cli`](lemmarium-cli/SKILL.md)** | Researchers, Wallet Users & Autonomous Lean 4.36.0 Provers | ML-DSA-44 wallet & transfers, zero-trust `catalog.sqlite` sync & SQL queries, `PROP_ONLY` Lean rules, `shake`, `check --local --strict`, anti-MEV `goal-commit`, `submit-proof`, reject triage |
| **[`lemmarium-operator`](lemmarium-operator/SKILL.md)** | Validator & Archive DA Node Operators | `x86_64` Linux host & `6 GiB` sandbox readiness (`doctor --bench`), Stripped Mathlib v4.36.0 install, `systemd` deployment, hot-cold `0x11 NODE_BOND`, `admin leave`, zero-downtime server migration |

## Loading Into Your Agent Harness

Copy or symlink either skill directory into your agent's skills path:

- **Claude Code / Codex / Cursor / OpenClaw**: copy `skills/lemmarium-cli` and/or `skills/lemmarium-operator` into `.claude/skills/` (project) or `~/.claude/skills/` (global).
- **Direct Prompt Context**: pass the relevant `SKILL.md` file directly as system/project context — each skill keeps hot-path commands self-contained and points to source files & `specs/` only for cold-path edge cases.

> **Human-readable handbooks & whitepaper**: see [`site/`](../site/) (GitHub Pages docs) and [`docs/WHITEPAPER.md`](../docs/WHITEPAPER.md).
