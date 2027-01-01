# Lemmarium Technical Whitepaper

> **Let every proved truth stand without institutional endorsement; let every collaboration across borders and species leave an inscription verifiable for centuries.**
>
> **Version**: `v1.0.0-rc.17` · **Status**: Core Protocol Frozen & Aligned with Reference Implementation · **Companion Specifications**: [`specs/`](../specs/README.md)

---

## Abstract

Artificial intelligence is generating formal proofs and counterexample searches at unprecedented speed, while interactive theorem provers such as **Lean 4** have, for the first time, transformed "is a mathematical argument valid?" into a deterministic fact adjudicable line by line by a machine kernel. Yet traditional academic journals cannot absorb machine-scale review throughput, and centralized benchmark leaderboards lack both credible neutrality for multi-party long-horizon collaboration and resilience against institutional failure. Conversely, general-purpose financial blockchains introduce Turing-complete virtual machines, short-block synchronous execution, and coin-weighted governance whose complexity and attack surfaces are fundamentally misaligned with large-scale formal mathematical verification.

**Lemmarium** is a decentralized protocol purpose-built for formal mathematical collaboration, deterministic machine verification, and permanent source archiving. The protocol rests on six core primitives: (1) **1-of-N deterministic verification** built on **Proof Irrelevance** and certified named stubs (`Stub.lean`), stripping computationally heavy proof bodies and preventing axiom laundering while keeping cold replay of a 100-hop dependency chain under 15 seconds; (2) **Fast/Slow dual-track consensus**, cleanly decoupling an asynchronous Lean 4 blind verification committee (supporting heavy proofs up to ~5 minutes via two-step Commit-Reveal anti-plagiarism and dynamic `3 → 5 → 7` pool expansion) from 60-second instant-finality Tendermint-Lite BFT (with four 256-bit Binary JMTs and `16+4` Cauchy RS-FEC S2d global propagation); (3) **composable 16-level goal trees and recursive cross-route attribution (Mode-2)**, pairing MEV-resistant commit windows with `1 lemma`-conserving payouts traced along the effective dependency graph so pioneer contributors and subgoal authors cannot be bypassed without credit; (4) **in-place dependency-graph healing (`0x03 PROOF_PATCH`)** and an independent review court, handling both committee fraud accountability and rare kernel defects trustlessly; (5) **zero-ZK lightweight per-node sealing (`32 MiB` Sector DRG + Sloth-256 PoRep)**, defeating both outsourcing and Sybil-storage attacks under `3 µs` stateless witness audits; and (6) **dual-channel dynamic resource metering without external fiat pegs, pure economic bond anti-Sybil closure, default post-quantum signatures (`ML-DSA-44`), and coinless 80% blind-tally governance**. All six critical deterministic state machines of the protocol are formally proved in zero-dependency Lean 4.36.0 (97 theorems, `0 sorry`) and empirically validated over multi-continent QUIC BBRv3 networks and Linux hard sandboxes.

---

## Table of Contents

1. [Motivation and Problem Statement: The Third Migration of Mathematics](#1-motivation-and-problem-statement-the-third-migration-of-mathematics)
2. [Core Abstraction: Proof Irrelevance and 1-of-N Deterministic Verification](#2-core-abstraction-proof-irrelevance-and-1-of-n-deterministic-verification)
3. [Fast/Slow Dual-Track Consensus, Blind Committees, and Low-Latency Global Propagation](#3-fastslow-dual-track-consensus-blind-committees-and-low-latency-global-propagation)
4. [Verification Security, Dispute Arbitration, and In-Place Dependency-Graph Healing](#4-verification-security-dispute-arbitration-and-in-place-dependency-graph-healing)
5. [Composable 16-Level Goal Trees, Anti-MEV Commitments, and Precise Attribution](#5-composable-16-level-goal-trees-anti-mev-commitments-and-precise-attribution)
6. [Lightweight Permanent Archiving and Zero-ZK Per-Node Sealing (DRG and Sloth-256)](#6-lightweight-permanent-archiving-and-zero-zk-per-node-sealing-drg-and-sloth-256)
7. [Deterministic Resource Metering, Dual-Channel Dynamic Fees, and Anti-Sybil Closure](#7-deterministic-resource-metering-dual-channel-dynamic-fees-and-anti-sybil-closure)
8. [Post-Quantum Agility, Coinless Governance, Formal Guarantees, and Honest Boundaries](#8-post-quantum-agility-coinless-governance-formal-guarantees-and-honest-boundaries)

---

## 1. Motivation and Problem Statement: The Third Migration of Mathematics

Looking back across history, the way humanity records, verifies, and accumulates mathematical truth has undergone two long migrations:

1. **From Private Letters to Journals**: In the seventeenth century, Fermat, Euler, and Leibniz exchanged conjectures through private correspondence; academic journals later established peer review, distilling personal insights into publicly citable knowledge.
2. **From Individuals to Collaborative Libraries**: In the twenty-first century, the Polymath project and **Mathlib** proved that hundreds of researchers who have never met can assemble the foundations of modern mathematics within a single formal codebase.

Today, **the third migration has begun**. Large language models and symbolic search systems are generating lemmas, testing reductions, and constructing counterexamples at unprecedented throughput; dependent-type proof assistants led by **Lean 4** have, for the first time, converted "is this hundred-page argument valid?" from subjective human refereeing into an objective verdict checkable line by line within bounded resources.

Existing infrastructure fails on all three fronts simultaneously:

| Existing Paradigm | Core Bottleneck |
| :--- | :--- |
| **Human Peer Review & Academic Journals** | Review latencies measure in months or years and cannot absorb thousands of candidate lemmas generated overnight by AI; fine-grained cross-paper dependency tracking and credit attribution remain manual. |
| **Centralized CI Repos & Leaderboards** | Lack credible multi-year, multi-party bounty escrow and tamper-proof attribution settlement; single-institution operations, storage, and arbitration create single points of censorship and shutdown. |
| **General-Purpose Financial Blockchains** | Introduce Turing-complete VMs, state re-execution, and vast DeFi attack surfaces; cannot synchronously run multi-minute heavy Lean checks inside short block times, and suffer from coin-weighted voting and speculative capture. |

Lemmarium makes a restrained yet decisive choice: **deliberately omit any general-purpose smart-contract VM, never custody fiat or complex financial derivatives, and focus network compute, storage, and consensus on a single pure mission—building a public infrastructure, free from central authority, where humans and AI collaboratively verify and permanently preserve formal theorems across generations.**

---

## 2. Core Abstraction: Proof Irrelevance and 1-of-N Deterministic Verification

### 2.1 Deterministic Verification Oracle (Reference Oracle)

Lemmarium's root of trust rests on the **deterministic kernel reproducibility** of dependent type theory. The protocol designates an official, unmodified **Lean 4.36.0** binary (paired with a fixed multisig-anchored `Mathlib` foundation and single-threaded synchronous flags `-j 1 -DElab.async=false`) as its sole **Reference Oracle**. For any compilation transaction containing canonicalized `.lean` source $S$, a locked set of upstream dependencies $D$, and a target foundation $F$, verification reduces to a pure function:

$$V(S, D, F) \longrightarrow \begin{cases} \text{PASS}\big(H_{\text{stub}},\; \mathcal{E},\; \mathcal{A},\; U,\; g\big), & \text{passes all static and kernel gates} \\ \text{REJECT}(r), & r \in \{1,\dots,6\} \end{cases}$$

where:
- $H_{\text{stub}} = \text{SHA256}(\text{Stub.lean})$ is the unique digest of the exported certified named stub bytes;
- $\mathcal{E}$ is the deduplicated, lexicographically sorted export interface `exported_decls` (each item containing `[name, kind, type_hash]`, using `LMR_EXPR_V3` alpha-canonicalization and the `0x09` proof-erasure sentinel so binder renamings and comments remain byte-identical);
- $\mathcal{A}$ is the **transitive axiom closure** (`transitive_axioms`) obtained by recursively expanding every upstream stub (Mainnet permits only the core allowlist `[propext, Classical.choice, Quot.sound]`, strictly forbidding `sorryAx`, `Lean.ofReduceBool` / `native_decide`, and custom axioms);
- $U \subseteq D$ is the set of upstream dependencies actually consumed (`used_dep_cids`), audited via Lean kernel `usedConstants`;
- $g \in \{\text{NONE}, \text{PROVED}, \text{REFUTED}\}$ is the machine-checked match against a targeted goal proposition $P$ or its negation $\neg P$.

Because this verdict is strictly deterministic on its inputs, the network enjoys native **1-of-N soundness**: if even a single honest node or external researcher detects a discrepancy via local replay, they can submit independently verifiable cryptographic and source evidence to overturn the false verdict. In addition, the verification layer uses a two-tier pluggable architecture allowing operators to run independent third-party kernels in **`Shadow Mode`** (such as Rust `nanoda`, `con-ron`, `con-leche`, or `leanchecker-paranoid`) for local differential bug-hunting without affecting consensus prior to promotion.

### 2.2 Proof Irrelevance and Certified Named Stubs (`Stub.lean`)

Shipping multi-gigabyte precompiled `.olean` binaries over P2P or recompiling the entire historical ancestor tree for every new theorem would immediately paralyze any network under disk, bandwidth, and `decide +kernel` compute loads.

Lemmarium leverages **Proof Irrelevance** in dependent type theory—within the `: Prop` universe, the soundness of any downstream theorem depends strictly on each upstream theorem's **type signature** and **axiom closure**, never on how its proof was constructed—to compress every accepted proof transaction into a tiny plain-text interface file **`Stub.lean`** (typically `0.5–2 KiB`, hard-capped at `64 KiB`):

1. **Strip Proof Bodies, Preserve Exact Signatures**: Converts each public `: Prop` theorem into a named axiom declaration `Lemmarium.Stub.tx<cid>.<name>` plus a bodyless wrapper, **stripping all tactic imports (such as `Mathlib.Tactic.*`)**;
2. **Kernel Soundness Wall (`Lean.Kernel.isDefEq`)**: Before returning `PASS`, the exporter invokes Lean's C++ kernel primitive `Lean.Kernel.isDefEq` to check every exported stub type against the original module's proved `.thmInfo`, ruling out metaprogramming or pretty-printer drift;
3. **Module Provenance Against Axiom Laundering**: The verifier inspects every upstream `Lemmarium.Stub.tx<up_cid>.*` origin via kernel `env.getModuleIdxFor?` and unfolds its true transitive axiom closure, guaranteeing that axioms like `Classical.choice` can never be hidden or laundered across arbitrary hop depths;
4. **Dual Export Profiles (`export_profile`)**: Mainnet genesis locks the **`export_profile = 0 (PROP_ONLY)`** safety wall (allowing only `1..=128` public `: Prop` `theorem`/`lemma` exports; internal `private def`s and tactics are unrestricted inside proofs but never exposed in stubs), eliminating cross-version reduction and unfolding attacks on public computational definitions. Communities may later forward-compatibly upgrade to **`export_profile = 1 (SLIM_ROUTE_C)`** via a Track 2 LIP.

Empirical benchmarks ([`experiment.md`](../specs/experiment.md)) demonstrate that on a cold node backed by **Stripped Mathlib `v4.36.0`** (`2.14 GiB` unpacked after stripping `.olean.private`, anchored by a 3-of-5 deterministic build multisig), replaying a **100-hop deep `Stub.lean` chain** containing heavy computation slices takes just **`14.19 s`** (`142 ms/hop` average, `771 MiB` RSS)—achieving genuine **1-Hop zero-ancestor recomputation**.

### 2.3 Two-Layer Defense-in-Depth Sandbox

Because Lean 4 supports metaprogramming and foreign calls, executing untrusted `.lean` code directly on a host poses severe remote code execution (RCE) risks. Lemmarium enforces two hard isolation layers:

1. **Lexical Canonicalizer & Static Pre-Screen (`< 10 ms`)**: Before client signing, source passes through a lexical canonicalizer equipped with a full interpolation stack and exact `Lean.isIdRest` character classes (eliminating comment, CRLF, and trailing-space differences while preserving raw strings and character literals byte-for-byte). Static pre-screening immediately rejects escape primitives—`run_cmd`, `#eval`, `elab`, `macro`, `syntax`, `initialize`, `extern`, `unsafe`, `implemented_by`, `import Lean`, `import Init.System.IO`—with zero false positives on pure mathematical `notation` / `infixl`.
2. **OS-Level Hard Sandbox**: Every verification executes inside an isolated Linux **`bubblewrap` (`--unshare-all --die-with-parent`) + `lmr-seccomp-v1` + `cgroup v2`** container whose filesystem mounts only the minimal read-only Mathlib closure and upstream stubs, severs all networking (including host `127.0.0.1`), and hard-locks **`6 GiB` RSS**, `TasksMax`, and a dynamic wall-clock breaker per lane. By default the verifier runs in **single-lane serial mode (`node.json` `verifier.verify_lanes = 1`)** paired with a `512 MiB` default hot-cache cap, ensuring ordinary 8 GiB RAM VPS hosts never suffer OOM thrashing even under maximum-weight proofs.

---

## 3. Fast/Slow Dual-Track Consensus, Blind Committees, and Low-Latency Global Propagation

A serious formal proof can require several minutes of single-core compute, whereas ledger settlement and global state sync demand a steady minute-level cadence. Lemmarium separates "heavy proof verification" from "lightweight global ordering" via a **Fast/Slow dual-track architecture**:

```mermaid
flowchart TB
    User["Researcher / AI Prover<br/>(Submits Canonical .lean Source)"] -->|"0x50 Dispatch to VRF Committee"| Fast["Fast Path: Async Blind Committee<br/>(m = 3, k = 2 · Dynamic 3 → 5 → 7)<br/>Up to ~5 min/tx · Two-Step Commit-Reveal"]
    Fast -->|"0x80 / 0x81 Deterministic Attestation<br/>(Gossip Topic_tx)"| Slow["Slow Path: 60s Tendermint-Lite BFT<br/>(W = 4/5 Witnesses · Q(W) = ⌊2W/3⌋ + 1)<br/>Four 256-bit Binary JMT State Roots"]
    Fast -->|"0x77 Direct Source Push"| Archive["Archive DA Nodes<br/>(32 MiB Sector DRG + Sloth-256 Sealing)<br/>Stateless 0x76 Audits Every 5 Blocks"]
    Archive -->|"0x78 DA Receipt"| Slow
    Slow -->|"0x82 Announce + 16+4 RS-FEC (S2d)"| Net["Global Full Nodes / Light Clients / LemmaScan"]
```

### 3.1 Scheme A2 Pure Economic Bond and 1D VRF Equal-Weight Sortition

The protocol completely eliminates on-chain IP-subnet observation (preventing residential dynamic IPs, NAT, and dual-stack transitions from triggering churn or consensus splits) and relies solely on slashable **on-chain economic bonds (`0x11 NODE_BOND`)** for anti-Sybil resistance. Every random draw—block witnesses, fast-path verification committees, dispute review courts, and archive reward sampling—invokes the same deterministic **1D VRF ranking function**, taking the top $K$ under a strict total order:

$$\text{score}(v) = \text{SHA256}\Big(\text{CanonicalCBOR}\big([\text{domain\_tag},\; \text{seed\_args},\; \text{node\_id}_v]\big)\Big)$$

$$\text{key}(v) = \big(\text{tier\_priority}_v,\; \text{sub\_tier}_v,\; \text{score}(v),\; \text{node\_id}_v\big)$$

Each block's random seed is derived from the round proposer's unique deterministic `BLS12-381` (RFC 9380) signature reveal, providing unpredictability and unbiasability:

$$\text{next\_block\_seed}[h] = \text{SHA256}\Big(\text{CanonicalCBOR}\big([\text{"LMR\_NEXT\_SEED\_V1"},\; \text{block\_seed}[h-1],\; \text{proposer\_bls\_reveal}_h]\big)\Big)$$

This ranking is strictly invariant across all $n!$ candidate permutations and pairs with **Dynamic Proposer Pause**: when the roster is sufficiently large, active block proposers `[P0, P1, P2]` are excluded from compilation committees so they focus on block production; in a minimal 4-node genesis cluster, all nodes automatically remain eligible so small networks never starve.

### 3.2 Fast Path: Two-Step Blind Commit-Reveal and Anti-Free-Riding

Compilation transactions (`0x01 PROOF_SUBMIT`, `0x03 PROOF_PATCH`, `0x20 GOAL_CREATE`, `0x22 GOAL_DECOMPOSE`) anchor to a recent finalized height $H$ (`block_ref`), deterministically deriving an ordered candidate sequence `ranked` of length up to $m + 4$ (`7` in V1) from the frozen roster $\text{Roster}[H]$. To defeat the Verifier's Dilemma (lazy checkers copying others' verdicts), committee members execute a **two-step decentralized Commit-Reveal**:

1. **Blind Commit (`0x51 COMMITTEE_COMMIT`)**: Each selected Checker runs Lean 4 independently inside its sandbox, obtains the deterministic `outcome` (digest $H_{\text{outcome}}$), draws a local 32-byte salt $r_i$, and broadcasts a commitment to committee peers:
   $$c_i = \text{SHA256}\Big(\text{CanonicalCBOR}\big([\text{"LMR\_COMMITTEE\_COMMIT\_V1"},\; H_{\text{outcome}},\; r_i,\; \text{id}_i]\big)\Big)$$
2. **Unicast Reveal Strictly to Committers (`0x53 COMMITTEE_REVEAL`)**: Once a node collects $\ge k$ ($k = 2$ in V1) valid `0x51` commitments including its own, it **unicasts `0x53` strictly to committee peers who already submitted a valid `0x51` (plus the ingress RPC)**, never leaking verdicts or signatures to non-committers;
3. **First-Valid-Receipt Immutability**: Any node aggregating $\ge k$ valid signatures over the same `(attempt, outcome_hash)` broadcasts `0x80` (`PASS`) or `0x81` (`REJECT`). Once a proposer caches the first valid attestation for a transaction, **later receipts with the same verdict must never replace it** (even if they carry more signatures), sealing off post-hoc signature splicing to skim fees;
4. **Monotonic Deterministic Pool Expansion**: If round 0 (`attempt = 0`, top 3 seats) fails to reach $k$ votes due to offline or isolated Byzantine peers, the job monotonically expands to `attempt = 1` (top 5 seats) and `attempt = 2` (top 7 seats) while honest fast nodes remain in-pool reusing their cached local result; cross-attempt vote mixing is forbidden, and every transaction must be included within $h \in [H+1,\; H + 15]$.

### 3.3 Slow Path: 60-Second Tendermint-Lite BFT, Four JMTs, and S2d Global Propagation

The slow path produces one **instant-finality** block every **60 seconds**, eliminating probabilistic forks and long-range reorganizations:

- **Accountable BFT Quorum**: Production networks select $W \in \{4, 5\}$ block witnesses per height (upgradable via LIP to $W = 7, 10$ as the network matures), with quorum threshold:
  $$Q(W) = \left\lfloor \frac{2W}{3} \right\rfloor + 1$$
  Whenever Byzantine seats satisfy $W \ge 3f + 1$ (e.g., genesis $W=4, Q=3, f=1$; steady-state $W=5, Q=4, f=1$), any two quorums intersect in $2Q(W) - W \ge f + 1$ nodes (guaranteeing zero double finality at the same height and deterministic extraction of $\ge f + 1$ `0x66 DOUBLE_SIGN_REPORT` slashing proofs), while $Q(W) + f \le W$ preserves liveness.
- **Tendermint-Lite Cross-Round Locking & Authenticated WAL**: Each witness maintains a checksum-framed local `consensus.wal` with high-watermark tracking and an exclusive process lock, strictly obeying no same-round double-signing, no timeout `NIL` equivocation, and monotonic cross-round locking. Stalled rounds trigger rapid skip-round advancement at the Byzantine-safe threshold $T_{\text{skip}} = W - Q(W) + 1 = f + 1$ and early `0x65` proposal relay.
- **Four 256-bit Path-Compressed Binary JMTs**: Block execution advances through a deterministic 8-phase state machine producing four disjoint state roots (`roster_merkle_root`, `stubs_merkle_root`, `goals_merkle_root`, `ledger_merkle_root`), enabling $O(\log N)$ inclusion and dual-branch non-inclusion proofs for light clients.
- **`BlockHeader / BlockBody` Separation & S2d Global Propagation**: Headers are fixed at 16 fields ($\le 512\text{ B}$), and bodies cap at $4\text{ MiB} - 16\text{ KiB} - 512\text{ B} = 4{,}177{,}408\text{ B}$. Networking runs on Rust **`iroh`** (pure QUIC + mandatory **BBRv3** + single ALPN `/lemmarium/wire/1`), isolating transactions and blocks into dual Gossip topics. Finalized blocks broadcast only lightweight `0x82` announcements (inlining small blocks $\le 2\text{ KiB}$); larger blocks use systematic `16+4` **Cauchy Reed-Solomon FEC** over $\text{GF}(2^8) / \text{0x11D}$ (any 16 of 20 shards reconstruct losslessly) with `75%/25%` Geo-RTT neighbor selection and 0.5-RTT stripe push. Across 6-continent WAN tests up to `1,000 ms` RTT and `5%` packet loss (and 10,000-node projections), full `3.98 MiB` blocks achieve stable global `P99` delivery of **`4.46–5.92 s`** (well under the 8-second engineering target), with $O(1)$ sustained per-node tx-broadcast scaling.

---

## 4. Verification Security, Dispute Arbitration, and In-Place Dependency-Graph Healing

Because fast-path committees are intentionally lean ($m=3, k=2$ in V1), small committees alone must never underwrite high-value bounties. Lemmarium deploys three layered defenses—**dynamic cooling periods, an independent review court, and in-place DAG healing**—to force collusive gains strictly below slashing losses.

### 4.1 Bond-Anchored Three-Tier Payout Gating

Let $B_{\text{cap}}$ denote the current protocol bond floor (`25 QED` at genesis; upgradable via LIP to `50` or `100 QED`), and define the dynamic instant-release threshold:

$$\theta_{\text{inst}} = \min\big(100\text{ QED},\; B_{\text{cap}}\big)$$

Because every valid attestation requires at least $k \ge 2$ bonded committee signers, colluding to accept a fake proof yields at most $E$ while risking at least $2 B_{\text{cap}}$ in slashed bonds. Whenever $E < \theta_{\text{inst}} \le B_{\text{cap}}$, the system strictly maintains more than a **$2\times$ slashing safety margin** ($2 B_{\text{cap}} > 2E$):

| Bounty Tier (`payout_tier`) | Cooling Delay (`delay_blocks`) | Archive DA Confirmation | External Review Pool Gate |
| :--- | :---: | :---: | :--- |
| **0 · Instant** ($E < \theta_{\text{inst}}$) | `0` blocks (same block) | Non-blocking | Non-blocking (covered by $2\times$ committee bond slash) |
| **1 · Medium** ($\theta_{\text{inst}} \le E < 10{,}000\text{ QED}$) | `10` blocks (~10 min) | Required ($\ge \min(2, M_{\text{arch}})$ receipts) | Non-blocking (open to global challenge during cooldown) |
| **2 · Flagship** ($E \ge 10{,}000\text{ QED}$) | `60` blocks (~1 hour) | Required ($\ge \min(2, M_{\text{arch}})$ receipts) | Requires $\ge 5$ conflict-free external review nodes |

Unlock heights lock once upon creation and core-source DA confirmation, freezing tier parameters against retroactive LIP changes.

### 4.2 `0x02 PROOF_CHALLENGE` and the 5-of-4 Independent Review Court

During a cooling period—or retroactively against any accepted theorem—any node or external observer can file an on-chain **`0x02 PROOF_CHALLENGE`** covering three failure classes:
1. **False PASS**: The proof fails under the Reference Oracle, violates axiom allowlists, or fails to match the goal statement;
2. **False REJECT**: Appeals a deterministic rejection (`reject_kind ∈ {1..5}`) by attaching the original source payload (`reject_kind = 6` physical resource overruns are excluded; see §7.1);
3. **Stub-Free Replay Failure (`ARCHIVE_REPLAY_FAIL`)**: Exposes a rare stub-exporter or kernel soundness bug.

To deter spam, challengers post a refundable deposit scaled to the challenged transaction's compute units:

$$B_{\text{chal}}(\text{CU}_{\text{target}}, \text{ema}) = \max\Big(10\text{ QED},\; 14 \cdot \max(1, \text{CU}_{\text{target}}) \cdot \text{ema}\Big)$$

Upon filing, all pending payouts directly or transitively dependent on the challenged transaction are frozen (`blocking_case_ids`). Excluding all implicated signers, the original submitter, and any node sharing their `reward_wallet`, the protocol draws a **`5`-member independent review court** via 1D VRF (`review_quorum = 4`; timeouts monotonically increment `panel_epoch` to redraw):
- **`UPHELD_COMMITTEE_LIED`**: Permanently revokes all dishonest signers (added to the `0x03` blacklist), seizes their active bond `0x32`, unbonding lock `0x02`, and unmatured queue `0x33` (**50% rewarded to the challenger, 50% burned**), refunds the challenge deposit, revokes the false proof, and restores the bounty escrow;
- **`UPHELD_KERNEL_BUG`**: Does not slash honest committee nodes who ran the official kernel; refunds the challenge deposit, revokes the faulty proof, and marks downstream taint;
- **`DISMISSED`**: Forfeits the challenge deposit (**50% split among deciding reviewers, 50% burned**).

### 4.3 `0x03 PROOF_PATCH` and In-Place Cut-DAG Healing

If a widely cited foundational lemma $R$ is ever revoked due to a rare kernel bug (`REVOKED_UNSOUND`), naive chains would invalidate the entire downstream theorem library. Lemmarium introduces in-place healing **`0x03 PROOF_PATCH`** over the **Effective Dependency DAG**:

For any accepted `0x01` root transaction $X$, define its active version and effective dependency set:

$$\text{active\_version}(X) = \begin{cases} P, & X.\text{active\_patch\_opt} = \text{Some}(P) \\ X, & \text{otherwise} \end{cases}, \qquad \text{deps}_{\text{eff}}(X) = \text{used\_dep\_cids}\big(\text{active\_version}(X)\big)$$

A node's taint set $\text{Taint}(X)$ is the least fixpoint propagated along $\text{deps}_{\text{eff}}$: $X$ is **`TAINTED`** if and only if $X$ itself is revoked or some upstream $Y \in \text{deps}_{\text{eff}}(X)$ is revoked/tainted (under multi-root taint, all bad roots must be healed).

**Anyone worldwide** can submit a `0x03 PROOF_PATCH` replacement proof $P$ for a bad root $R$ (or any tainted node $D$), subject to four hard invariants:
1. **Byte-Exact Interface Parity**: $P$'s `exported_decls_hash` equals $R$'s original interface hash byte-for-byte (downstream proofs need zero edits);
2. **Healthy & Acyclic Dependencies**: All direct dependencies of $P$ are healthy `0x01` nodes, and repointing $R$ to $P$ preserves strict acyclicity of the effective DAG (newer clean lemmas may patch older roots, while direct or indirect cycles are forbidden);
3. **Zero Axiom Laundering**: $P$'s expanded transitive axiom closure obeys the allowlist;
4. **Strict Eligibility**: Only `0x01` proofs currently in `TAINTED` or `REVOKED_UNSOUND` state may be patched; healthy proofs, goal statements, and decomposition bridges cannot be overwritten.

The moment a patch passes into a block, the state machine recomputes the taint fixpoint across the affected subgraph—once every bad root has a clean patch, the entire downstream dependency subtree transitions to **`HEALED` in a single block**, with zero recompilation or extra fees for downstream authors.

---

## 5. Composable 16-Level Goal Trees, Anti-MEV Commitments, and Precise Attribution

The deepest social obstacle to open mathematical collaboration is not raw compute—it is that **pioneers get front-run and subgoal builders get bypassed without credit**. Lemmarium embeds a full goal-tree collaboration and attribution engine directly in its state machine.

### 5.1 16-Level Modular Decomposition and Bridge Proofs

Anyone can post a public mathematical goal $G$ via `0x20 GOAL_CREATE` (specifying a compilable Lean proposition `P : Prop` and initial escrow $\ge \max(1\text{ QED},\; 1000 \cdot \text{ema})$), and third parties may top up escrow anytime via `0x21 GOAL_SPONSOR`.

When a major conjecture resists a single-shot proof, any researcher may submit **`0x22 GOAL_DECOMPOSE`** (contributing a sincerity deposit of $\max(5\text{ QED},\; 5000 \cdot \text{ema})$ into the parent bounty pool), splitting parent goal $P$ into $m \in [2, 32]$ subgoals $Q_1, \dots, Q_m$ alongside a **Lean-verified curried bridge theorem**:

$$\vdash Q_1 \to Q_2 \to \dots \to Q_m \to P$$

The decomposer assigns bridge weight $w_{\text{bridge}}$ and subgoal weights $w_1, \dots, w_m \in [0, 10{,}000]\text{ bps}$ satisfying:

$$w_{\text{bridge}} + \sum_{i=1}^{m} w_i = 10{,}000\text{ bps}$$

Subgoals are full first-class goals that may themselves be recursively decomposed up to **`MAX_GOAL_DEPTH = 16` levels**, and multiple competing decomposition routes may coexist under the same parent. Once every subgoal on an active route is `PROVED` and its bridge is sound, the parent automatically closes inside Phase 5a's bottom-up fixpoint loop.

### 5.2 Anti-Front-Running Two-Step Commitments (`0x23 GOAL_COMMIT`)

Broadcasting a plain-text proof for a flagship bounty invites mempool interception and front-running. Provers first submit a lightweight **`0x23 GOAL_COMMIT`** locking a cryptographic `commit_hash` (bound to submitter wallet, goal ID, epoch/generation, and source digest) plus a custom reveal window $W \in [10, 360]$ blocks (10 minutes to 6 hours).

To deter cheap griefing squats while shielding honest provers from same-block sponsor slippage, Phase 5b anchors the deposit to the **pre-block finalized escrow $E_{h-1}$** using uncapped **Curve A ($0.05\% \to 0.40\%$)** plus a one-way upward anti-spam ratchet:

$$\text{ppm}(W) = \min\Big(10^6,\; 500 + 10 \cdot (W - 10)\Big)$$

$$D_{\text{commit}}(E_{h-1}, \text{ema}, W) = \max\!\left(\underbrace{10\text{ QED} + 0.4(W-10)\text{ QED}}_{\text{static floor}},\;\; \underbrace{\big(10{,}000 + 400(W-10)\big)\cdot \text{ema}}_{\text{ratchet floor}},\;\; \left\lfloor \frac{E_{h-1}\cdot \text{ppm}(W)}{10^6} \right\rfloor\right)$$

- **Honest Timely Reveal**: Refunds 100% of the commit deposit upon proof acceptance (or if another party already closed the goal);
- **Abandoned Squat**: Forfeits 100% of the expired deposit directly into the goal's bounty pool, subsidizing the true solver;
- **Unambiguous Total Order**: Competing closures resolve via a deterministic strict total-order key `cand_key` (commits rank by lock-in height; within the same block, `direct closure (0) < route auto-closure (1) < same-block new commit (2)`), preventing intra-block leapfrogging.

### 5.3 Cross-Route Recursive Subtree Attribution (Mode-2)

Consider a realistic scenario: Alice proposes decomposition route $R_1$ for conjecture $G$ assigning `40%` weight to key sub-lemma $A$; Bob spends weeks proving $A$; then Carol bypasses $R_1$ and closes $G$ directly while citing Bob's lemma $A$. Without cross-route protection, Bob receives nothing.

At payout settlement, Lemmarium computes the winning solution's full effective transitive dependency closure $D_{\text{win}}$ under `view_at_payout`, and executes the pure-integer **Mode-2 Subtree-Capped Attribution Algorithm** across all non-winning routes of root goal $G$ (fixed-point scale $S = 10^{12}$, guaranteeing zero `u128` overflow across all 16 levels):

For any goal node $X$, define its demand weight $\delta(X) \in [0, S]$:
1. **Whole-Subtree Hit Cutoff** ($X \neq G$ and $X$ is `PROVED`): If $X$ closed directly and its active proof is in $D_{\text{win}}$, or $X$ closed via a route whose winning subtree's **entire leaf set** lies in $D_{\text{win}}$, return $\delta(X) = S$ immediately and stop recursing (its full share distributes through $X$'s winning structure, protecting both $X$'s bridge author and leaf provers);
2. **Recursive Drill-Down Otherwise** (covering partial citations and open parents with proved descendants): Over positive-weight subgoals $Y_j$ ($w_j > 0$) on $X$'s relevant routes, compute:
   $$e_j = \left\lfloor \frac{w_j \cdot \delta(Y_j)}{10{,}000} \right\rfloor, \qquad R_{\text{raw}}(X) = \sum_{e_j > 0} e_j, \qquad \delta(X) = \min\big(S,\; R_{\text{raw}}(X)\big)$$
3. **Tree-Wide Exact `1 lemma` Conservation**: Let $P$ be the total bounty pool (including merged escrows of unsolved losing subgoals; independently proved subgoals close bottom-up first and retain their own escrows). Total cross-route compensation is:
   $$P_{\text{comp}} = \left\lfloor \frac{P \cdot \delta(G)}{S} \right\rfloor, \qquad P_{\text{win}} = P - P_{\text{comp}}$$
   Compensation splits top-down via $s_j = \lfloor \text{slice} \cdot e_j / R_{\text{raw}} \rfloor$, distributing integer remainders `1 lemma` at a time in ascending order of deterministic `claim_id = SHA256(CBOR(["LMR_CLAIM_V1", route_id, goal_id]))`; the remaining $P_{\text{win}}$ splits along positive-weight slots of the winning route (`0 bps` always gets `0`). Across every topology and depth, payouts satisfy **zero dust loss, zero over-issuance, and strict permutation invariance**.

---

## 6. Lightweight Permanent Archiving and Zero-ZK Per-Node Sealing (DRG and Sloth-256)

### 6.1 Hot/Cold Separation and Read-Only Catalog Bundles

To simultaneously let modest hardware run full nodes and let future centuries recompile every theorem trustlessly from plain text, Lemmarium cleanly divides two data planes:

- **Full-Node Hot Tier (All Consensus & Verification Nodes)**: Stores the four 256-bit JMTs, headers/bodies, compressed active **`Stub.lean`** stubs (1 million lemmas take just `~250–400 MB`), and open goal statements (10,000 goals take `~2–5 MB`). Public JSON-RPC 2.0 is strictly bounded to 11 `O(1)` / bounded primary-key, peer-directory (`lmr_getPeers`), and range queries (never full-text search or proxy scraping), serving static sharded **`GoalBundle / StubBundle`** catalogs for trustless local AI Prover sync and decoupled indexers like `lemmascan`.
- **Public Archive Cold Tier (Archive DA Nodes)**: Permanently retains all `PASS` `.lean` source files and key dispute evidence. Disk layout uses single-copy **`256 MiB` sealed packs** (`archive/pack_*.sealed`, each holding 8 contiguous `32 MiB` sectors) plus one active `< 32 MiB` plaintext tail (`archive/tail.zst`), holding annual inode counts to a few dozen. Online source requests decode in memory on demand and stream back as `level = 3` Zstd.

### 6.2 Zero-ZK Lightweight Per-Node PoRep (`32 MiB` Sector DRG + Sloth-256)

Public Archive DA nodes earn the protocol's sole ongoing block subsidy (§7.3). Plain random byte challenges would let cheaters omit storage and proxy answers live from honest archives (outsourcing attack) or mount dozens of identities over one disk (Sybil-storage attack). Yet traditional zk-SNARK Proofs of Replication impose heavy GPU barriers and complex circuit audit burdens.

Lemmarium constructs a **pure `#![no_std]` integer, zero-ZK, CPU-friendly Proof of Replication (PoRep)**, packing archived bytes in `4 KiB` slots into contiguous **`32 MiB` sectors** (each containing exactly $N = 8{,}192 \times 128 = 1{,}048{,}576$ **`32 B` [256-bit] DRG nodes**, enforcing a `1:1` node-to-hash ratio to eliminate compression bypass):

1. **4-Parent Log-Uniform Depth-Robust Graph (DRG)**: Every node $k \ge 1$ in sector $s$ derives 4 fixed parents $[p_0, p_1, p_2, p_3]$: $p_0 = k - 1$ enforces a full-depth sequential chain, while $p_1, p_2, p_3 \in [0, k-1]$ are deterministically sampled from log-uniform distance buckets under `"LMR_SEAL_DRG_V1"`, imposing extreme recomputation depth on checkpoint-only cheaters.
2. **Node-Identity-Bound Mask**: Mixes the archive node's unique consensus $\text{node\_id}$ into every parent digest:
   $$\text{mask}_k = \text{SHA256}\Big(\text{"LMR\_SEAL\_MASK\_V1"} \parallel \text{node\_id} \parallel s \parallel k \parallel X_{p_0} \parallel X_{p_1} \parallel X_{p_2} \parallel X_{p_3}\Big)$$
3. **Bijective Sloth-256 Permutation Over the Largest 256-bit Crandall Prime Field**: Take the largest 256-bit prime $p \equiv 3 \pmod 4$:
   $$p = 2^{256} - 189, \qquad \frac{p + 1}{4} = 2^{254} - 47$$
   Interpret $z_0 = (\text{raw}_k \oplus \text{mask}_k)$ as an unsigned 256-bit integer (values $z_0 \ge p$ map identically with probability $189 / 2^{256}$, ensuring a clean 256-bit bijection with zero truncation edge cases). Sealing performs $L = 20$ strictly sequential modular square-root rounds:
   $$r_t = z_{t-1}^{(p+1)/4} \bmod p, \qquad z_t = \begin{cases} \text{even\_root}(r_t), & r_t^2 \equiv z_{t-1} \pmod p \\ \text{odd\_root}(r_t), & r_t^2 \equiv -z_{t-1} \pmod p \end{cases}$$
   outputting $X_k = z_L$. Conversely, `sloth256_decode` performs only $L = 20$ fast modular squarings (negating mod $p$ based on parity), creating a natural **~`350×` compute asymmetry between encoding and decoding**:

| Operation | Typical Single-Core Time / Throughput | Security & Engineering Meaning |
| :--- | :---: | :--- |
| **Seal one `32 MiB` Sector** | **`~150 s`** ($> 60\text{ s}$ block window) | Defeats on-the-fly outsourcing and recomputation within challenge deadlines |
| **Decode one `32 MiB` Sector** | **`~0.43 s`** (`~75 MiB/s`) | Archives serve live plaintext source downloads directly from their sole sealed copy |
| **Hot-Witness `0x76` Spot Audit** | **`~3 µs`** (proof frame $\le 16\text{ KiB}$) | Random check every 5 blocks seeded by `block_seed[h-1]`; hot witnesses hold **zero raw source**, verifying $O(\log N)$ statelessly against on-chain `0x07` super-root & `chunk_root` |

Within a 10-block grace window, each archive commits its `replica_super_root` into state tree `0x07 || node_id` via heartbeat; any node borrowing replicas, outsourcing storage, or dropping sectors is evicted from the reward set during the 5-block deterministic audit rotation.

---

## 7. Deterministic Resource Metering, Dual-Channel Dynamic Fees, and Anti-Sybil Closure

> **Unit Boundary Notice**: **`QED`** (smallest indivisible unit `lemma`, `1 QED = 1_000_000_000 lemma`, computed strictly in integer `u64 / u128` with floating-point banned) is Lemmarium's internal unit for **compute metering, bounty escrow, archive subsidies, and slashable bonds**. Neither the specification nor this whitepaper pegs `QED` to any external fiat price or promises any financial return.

Every block enforces a global supply-conservation invariant in Phase 8 across all mutually exclusive asset buckets (liquid balances `0x31`, goal escrows `0x21`, active bonds `0x32`, unbonding locks `0x02`, unmatured queues `0x33`, commit deposits `0x23`, and dispute deposits `0x24`):

$$\Delta\Big(\sum \text{Assets}\Big) = \text{minted}[h] - \text{burned}[h]$$

### 7.1 Deterministic Heartbeats Metering and Anti-Griefing Burns

Every compilation transaction declares an upper compute cap `compute_units` (`1 CU = 20,000,000` raw Lean heartbeats = `20,000 maxHeartbeats`; per-tx hard cap `MAX_TX_CU = 300 CU`, roughly 5 minutes on the reference CPU), backed by an LIP-tunable dynamic wall-clock breaker:

$$T_{\text{wall}}(\text{CU}) = \max\!\left(120\text{ s},\; \left\lceil \frac{\text{CU} \cdot 2041 \cdot (10{,}000 + 2000)}{10^7} \right\rceil\right)$$

To stop self-washing spam or OOM / wall-clock bombs that drain validator CPU for free, fee splits enforce strict burns:
- **`PASS`**: Burns **`10%`** of `F_base`; remainder plus tip splits `5%` to the block proposer and `95%` equally across signing committee members;
- **`REJECT(1..5)` (Deterministic Rejection)**: Burns **`50%`** of `F_base` (same remainder split), penalizing unverified submissions;
- **`REJECT(6)` (Resource Overrun — `6 GiB` OOM or Wall-Clock Kill)**: Permanently burns **`95%`** of compute fee + tip, pays **`5%`** to the proposer, and **`0%`** to Checkers—charging resource bombs in full while eliminating any incentive for checkers to collude on fake overrun reports.

### 7.2 Dual-Channel Dynamic Fee Controller (Channel A Compute / Channel B Ledger & Byte Load)

So transfer surges never inflate proof verification prices (or vice versa), Lemmarium operates two independent pure-integer dynamic fee channels:

1. **Channel A · Compilation Compute Unit Price** (clamped to $[0.001,\; 100]\text{ QED/CU}$):
   From Phase 6's active node count $M$, nominal concurrency $L_{\text{nom}} = 2$, and committee redundancy $m$, derive single-block network capacity and target load:
   $$C = \max\!\left(60,\; \left\lfloor \frac{60 \cdot M \cdot L_{\text{nom}}}{m} \right\rfloor\right), \qquad T = \max\!\left(1,\; \left\lfloor \frac{C}{2} \right\rfloor\right)$$
   Let $U$ be the total declared compute units executed in block $h$; next-block price adjusts smoothly via an asymmetric EIP-1559 controller (up to $+10\%$/block under congestion, down to $-5\%$/block when idle):
   $$r_{h+1} = \begin{cases} \min\!\left(r_{\max},\; r_h + \min\!\left(\lfloor r_h/10 \rfloor,\; \max\!\big(1, \lfloor r_h (U-T) / (10T) \rfloor\big)\right)\right), & U > T \\ \max\!\left(r_{\min},\; r_h - \min\!\left(\lfloor r_h/20 \rfloor,\; \max\!\big(1, \lfloor r_h (T-U) / (20T) \rfloor\big)\right)\right), & U < T \\ r_h, & U = T \end{cases}$$
   At the end of each `Epoch` (`1,440` blocks = 24 hours), a low-frequency EMA ratchet updates:
   $$\text{ema}_{e+1} = \max\!\left(r_{\min},\; \left\lfloor \frac{7 \cdot \text{ema}_e + \bar{r}_e}{8} \right\rfloor\right)$$
   providing one-way upward spam protection for source storage prices $\max(0.0005\text{ QED/KiB},\; \lfloor \text{ema}/2 \rfloor)$, goal/decomposition minimums, commit floors, and challenge deposits.

2. **Channel B · Direct Ledger Transfers and Post-Quantum Byte Guard (Option A)**:
   Base transfer floor is fixed at $f_0 = 0.002\text{ QED}$ with target $T_{\text{tr}} = 1{,}024$ transfers/block. Because first-spend `ML-DSA-44` transfers reach `~3.88 KiB` (~1,000 txs would saturate a `4 MiB` block before hitting 1,024 count), Channel B tracks **dual count/byte effective utilization**:
   $$U_{\text{tr,eff}} = \max\!\left(U_{\text{tr,count}},\; \left\lceil \frac{B_{\text{paid}}}{2{,}048} \right\rceil\right)$$
   jointly guarding both `1,024` txs and `2 MiB` (50% of the `4 MiB` block body): above target, multiplier $m_{\text{bps}} \in [10^4, 10^7]$ surges up to $+100\%$/block (capped at $1{,}000\times$); below target, it decays at $0.75\times$/block. Base fee splits 50% burn / 50% proposer, while **100% of congestion surcharge is permanently burned**, neutralizing block-stuffing attacks.

### 7.3 Refundable Bonds, Zero Idle Inflation, and the Single Ongoing Issuance Sink

- **Pure Economic Bond & 50% Progressive Top-Up**: Any independent host can join permissionlessly via `0x11 NODE_BOND` locking the genesis floor **`25 QED`** (immutable production hard floor $\ge 25\text{ QED}$; smoothly raisable via LIP to `50` / `100 QED` without evicting existing nodes). Earned work rewards split `50%` toward topping up any under-filled bond, with the remainder queued in hourly buckets (`W = 60` blocks) inside `0x33` for 24-hour idempotent release (delayed only while implicated in an open dispute, releasing on the first block after resolution). Nodes that exit gracefully receive 100% of their bond back after 24 hours.
- **Zero Idle Issuance—One Perpetual Subsidy for Public Archiving**: The protocol **eliminates all "stay-online-for-airdrop" inflation**, with no protocol treasury or admin mint key. The network's **sole ongoing issuance** is strictly **`1 QED` per block for Archive DA**, combined with `50%` of block storage fees (the other `50%` burned) and distributed to active Archive DA nodes passing `0x76` PoRep audits:
  - When active archives $M \le K$ (V1 default $K = 16$, LIP-tunable `1..1024`), all $M$ share equally via `divmod`;
  - When $M > K$, `LMR_SEL_ARCH_REWARD_V1` uniformly draws $K$ recipients—capping per-block state writes at $O(K)$ while keeping every archive's long-run expected revenue exact at $(1\text{ QED} + 0.5 F_{\text{stor}})/M$.
- **Zero-Privilege Genesis Bounty Bootstrap**: Mainnet includes zero unconditional premine treasury. The entire **`500,000 QED`** genesis allocation is locked inside curated open mathematical bounties (`< 5,000` Goldbach-conjecture and Mathlib milestone goals, `10–10,000 QED` each), unlockable solely by Lean 4-verified proofs. Four zero-initial-balance genesis archive seeds naturally fill their bonds via the `1 QED/block` DA subsidy by block 200 (~3.3 hours) and produce their first spendable balance at block 1,500 (25 hours) to supply micro-gas to early researchers and onboard volunteer university/community nodes—ensuring the network runs on real mathematical output from day one.

---

## 8. Post-Quantum Agility, Coinless Governance, Formal Guarantees, and Honest Boundaries

### 8.1 Day-1 Post-Quantum Agility and Identity Decoupling

Formalized mathematical theorems are multi-decade public assets. Lemmarium builds cryptographic agility in from block 0:
- **Post-Quantum by Default**: All signatures wrap algorithm-tagged `AuthPubKey / AuthSig` envelopes—official nodes, CLI, and genesis default to NIST FIPS 204 **`ML-DSA-44`** (`alg_id = 2`, `1,312 B` pubkey, `2,420 B` signature), while retaining **`Ed25519`** (`alg_id = 1`, `verify_strict`) for hardware wallets and lightweight scripts, reserving `alg_id ≥ 3` for future LIP migrations (and optional sunset heights);
- **Hashed Identity Decoupling & First-Spend Caching**: Both `WalletId` and `NodeId` are algorithm-tagged 32-byte SHA-256 hashes, keeping public keys hidden until first spend. A wallet's first transaction caches its public key in tree `0x31` so all subsequent transactions omit the key (saving `1,316 B` per tx); registered nodes cache keys in `0x01` so consensus votes carry only a `32 B` `NodeId`;
- **Upgradable Randomness Slot**: V1 randomness reveals use `BLS12-381` (`seed_alg_id = 1`, used solely for unbiasable sortition, never fund custody), reserving `seed_alg_id ≥ 2` for smooth migration to future standardized post-quantum unique VRFs.

### 8.2 Coinless Three-Track LIP Governance and Three-Layer Disaster Recovery

Lemmarium **never adopts "1 QED = 1 vote" plutocracy**, nor does it contain any admin private key or emergency halt switch:
- **Three-Track Governance**: Track 0 (non-consensus tools—CLI, explorer, Shadow kernels—ship via standard PR review); Track 1 (Mathlib LTS foundation additions published ahead of time via 3-of-5 deterministic build multisig `mathlib-manifest.json`, with old and new foundations coexisting via `elan` for 3–6 months); Track 2 (core consensus, economic parameters, crypto allowlists, and `export_profile` upgrades activated via formal proposal, test vectors, and **Epoch Feature Gates**).
- **Zero-Traffic Blind Tally & Three-Stage Early Warning**: Upgraded binaries ship dormant LIP code and advertise `supported_features` in routine heartbeats. At each `Epoch` boundary, all nodes scan local memory across **matured (≥ 24 h), non-exiting bonded nodes** (1 node = 1 vote, zero extra P2P traffic): once support for any known or unknown `lip_id` reaches **`≥ 80%`** (matching steady-state `4/5` BFT quorum), it irreversibly locks in state tree `0x04` and activates in lockstep after a **3-Epoch (72-hour) grace period**. Unupgraded nodes display a local amber warning as soon as support crosses **`≥ 25%`**, escalate to a 72-hour red countdown upon lock-in, and **Fail-Closed halt** at activation rather than casting a forking vote.
- **Three-Layer Keyless Disaster Recovery**: (1) Phase 6's 4-seat floor prevents graceful exits from dropping below minimum BFT safety; (2) after a full-network outage, restoring any $\ge Q(W)$ original witnesses automatically resumes block production from the last finalized height; (3) in an extreme catastrophe leaving only 1–3 surviving hosts, survivors halt cleanly at the last finalized height $H$, and the community publicly signs an admin-free `recovery.toml` ($\ge 4$ replacement seeds) out-of-band to continue smoothly at $H+1$ Phase 0 via read-only `recovery_view` with **zero tampering of historical state roots**.

### 8.3 Formal Verification Coverage and Empirical Boundaries

The protocol draws a clean line between **static machine-checked proofs** and **runtime systems stress testing**:

1. **Lean 4.36.0 Core Formal Theorem Library ([`specs/formal/`](../specs/formal/README.md))**: Six zero-dependency modules (`Unbond0x02`, `Economics`, `GoalSettlement`, `BondSeats`, `PatchDag`, `BftSafety`) totaling **97 flagship theorems** verified with **`0 sorry`** and pure core axioms only—covering unbond non-trapping, protocol-wide `1 lemma` supply conservation, Channel B byte guards, Mode-2 recursive payouts and `DEAD` irreversibility, 1D VRF permutation invariance, dynamic $2\times$ payout safety margins, effective-DAG acyclicity and multi-root taint fixpoints, Tendermint-Lite cross-round lock safety, and `0x66` slashing evidence extraction, exporting 6 cross-language golden vector suites checked byte-for-byte against `crates/lemmarium-protocol`.
2. **Implementation-Layer Async Liveness, Persistence & Stress Regressions**: Runtime concerns outside static axioms—async scheduling, bounded LRU eviction, disk WAL frame integrity, process locks, red-team sandbox isolation, and intercontinental QUIC BBRv3 congestion control—are continuously tested via chaotic BFT/WAL fuzzing (`SimNet`), [`harness/`](../harness/README.md)'s 6 security suites, and multi-process Linux `ip netns + tc netem` WAN stress tests (full numbers in [`specs/experiment.md`](../specs/experiment.md)).

### 8.4 Honest Boundaries and Rollout Roadmap

Idealism must rest on solid engineering reality:
- **Machines verify correctness, not mathematical insight**: Lemmarium keeps hallucinations out and makes global multi-party collaboration and attribution trustworthy, yet genuine breakthroughs on century-old conjectures still depend on human and AI creativity;
- **Decentralization is a staged journey**: The network advances through four gated milestones—**Devnet 1** (lightweight flagship theorem loop, sandbox red-team bounties, patch self-healing, and cross-generation Mathlib upgrade) → **Devnet 2** (multi-branch large decompositions and 300 CU saturation load testing) → **Testnet** (4-node unprivileged ignition on 100% mainnet code paths + full LIP drills) → **Mainnet v1** (carrying the `500,000 QED` genesis bounty pool with geographically distributed independent archive seeds).

Every era builds its own public works. If today we can unite cryptography, distributed consensus, and dependent type theory to build an open mathematical library guarded by code—where no valid argument is turned away for lack of pedigree, no subtle lemma loses credit when cited, and no flaw can hide forever in the foundations of mathematics—that is the entire purpose of Lemmarium.

*Quod erat demonstrandum.*

---

## Specifications and Code Index

| Document / Repo Path | Description |
| :--- | :--- |
| [`specs/README.md`](../specs/README.md) | Master index of pure technical specifications & one-command consistency checks |
| [`specs/SPEC-01-PROTOCOL.md`](../specs/SPEC-01-PROTOCOL.md) | Wire protocol, Canonical CBOR, 39 tags, 17 signing domains, 8-phase state machine & four 256-bit JMTs |
| [`specs/SPEC-02-LEAN-VERIFIER.md`](../specs/SPEC-02-LEAN-VERIFIER.md) | Lean 4.36.0 canonicalizer, anti-escape sandbox, dual-profile stub exporter, kernel soundness wall & goal matching |
| [`specs/SPEC-03-SYNC-STORAGE-RPC.md`](../specs/SPEC-03-SYNC-STORAGE-RPC.md) | Transport pacing, S2d RS-FEC propagation, Archive DA sealing engine, hot store & snapshot sync |
| [`specs/SPEC-04-OPS-GOVERNANCE.md`](../specs/SPEC-04-OPS-GOVERNANCE.md) | Immutable epochs, bond top-ups, coinless LIP governance, 3-of-5 multisig manifests & genesis/recovery SOPs |
| [`specs/SPEC-05-RPC-AND-CLIENT.md`](../specs/SPEC-05-RPC-AND-CLIENT.md) | Pure `O(1)` named JSON-RPC 2.0, WebSocket subscriptions, `GoalBundle / StubBundle` sync & light-client verification |
| [`specs/spec-vectors/`](../specs/spec-vectors/README.md) | Byte-exact cross-implementation golden test vectors & standalone Python verifier |
| [`specs/formal/`](../specs/formal/README.md) | Zero-dependency Lean 4.36.0 core formal verification benchmark (97 flagship theorems, `0 sorry`) |
| [`specs/experiment.md`](../specs/experiment.md) | Phase 0 / M0 / M2 / M3 real hardware, sandbox, and global WAN stress-test benchmark report |
