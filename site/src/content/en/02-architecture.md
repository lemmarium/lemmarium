# Architecture & Design Principles

This page breaks down Lemmarium's key engineering trade-offs from a systems perspective. For full mathematical derivations and boundary proofs, see the [Technical Whitepaper](#/whitepaper).

---

## 1. Why Certified `Stub.lean` Instead of Passing `.olean`?

In the Lean 4 ecosystem, a computationally heavy proof of just a few dozen lines (for example, one using `decide +kernel`) can take several minutes to elaborate and produce tens or hundreds of megabytes of binary `.olean` artifacts. If a blockchain forced every node to recompile the entire historical theorem library from genesis, network sync would collapse after only a few hundred proofs.

Lemmarium exploits **Proof Irrelevance** in dependent type theory: in the proposition universe `: Prop`, the validity of any downstream theorem depends solely on the **type signature** and **axiom closure** of its upstream theorems, never on how their proofs were constructed.

Accordingly, once a `0x01 PROOF_SUBMIT` passes Lean 4.36.0 verification, the protocol commits only a **`0.5–2 KiB`** plain-text certified stub **`Stub.lean`** into the active state tree:

- All proof bodies and tactic imports (such as `Mathlib.Tactic.*`) from the original module are completely stripped;
- The exporter invokes Lean's C++ kernel primitive `Lean.Kernel.isDefEq` to verify that every stub declaration type is definitionally equal to the original `.thmInfo`, eliminating pretty-printer discrepancies;
- The verifier inspects every upstream stub origin via `env.getModuleIdxFor?` and expands its true transitive axiom closure, **completely blocking axiom laundering**;
- Even across a **100-hop deep dependency chain**, a fresh node cold-replays the entire stack in just **`14.19 s`** (`142 ms/hop` average), achieving true **1-Hop zero-ancestor recomputation**.

---

## 2. Fast/Slow Dual-Track Consensus & Blind Verification Committee

Verifying a formal proof can take anywhere from 10 seconds to 5 minutes, whereas ledger settlement and state sync demand a steady 60-second heartbeat. Lemmarium decouples them into a **Fast Path (asynchronous blind verification)** and a **Slow Path (60s BFT finality)**:

```mermaid
flowchart LR
    Prover["Researcher / AI Prover<br/>(lemmarium-cli)"] -->|"0x50 Source Dispatch"| Fast["Fast Path: Blind Committee<br/>m=3, k=2 (dynamic 3→5→7)<br/>Two-Step Commit-Reveal"]
    Fast -->|"0x80 PASS / 0x81 REJECT<br/>Deterministic Attestation"| Slow["Slow Path: 60s Tendermint-Lite BFT<br/>W=4/5 Witnesses · 4 × 256-bit JMT"]
    Fast -->|"0x77 Direct Source Push"| Arch["Archive DA Nodes<br/>32 MiB Sector DRG + Sloth-256"]
    Arch -->|"0x78 DA Receipt"| Slow
    Slow -->|"0x82 Announce + 16+4 RS-FEC"| Net["Global Full Nodes · catalog.sqlite · LemmaScan"]
```

### Anti-Plagiarism (Two-Step Blind Commit-Reveal)
If committee members broadcast verification verdicts directly, lazy checkers could wait and copy others' signatures to collect fees without running Lean. Lemmarium seals off free-riding with three locks:
1. **Blind Commit (`0x51`)**: Each selected Checker runs the sandbox independently and broadcasts `SHA256(CBOR(["LMR_COMMITTEE_COMMIT_V1", outcome_hash, salt, node_id]))`;
2. **Unicast Reveal Only to Committers (`0x53`)**: After observing $\ge k$ valid `0x51` commits, a Checker unicasts its verdict and signature *only* to committee peers who also submitted a valid `0x51`;
3. **First Valid Attestation Is Immutable**: Block proposers lock the first valid `0x80/0x81` certificate received for a transaction—later certificates with the same verdict cannot displace it even if they carry more signatures.

### Low-Latency Global Propagation (`iroh` QUIC BBRv3 + S2d RS-FEC + Strict Direct-Only)
Block headers are fixed at $\le 512\text{ B}$ and block bodies are capped at `4,177,408 B`. Small blocks ($\le 2\text{ KiB}$) ride inline inside `0x82` announcements, while larger blocks are encoded with systematic `16+4` **Cauchy Reed-Solomon FEC** (any 16 of 20 shards losslessly reconstruct the block) and propagated over `iroh` QUIC BBRv3 with `75%/25%` Geo-RTT peer selection. Under harsh 6-continent WAN tests, full `3.98 MiB` blocks reach global P99 delivery in **`4.46–5.92 s`**. Furthermore, the node transport enforces `DirectPathOnlyHook` and pre-send direct-path gating to prohibit relaying application traffic—public or self-hosted iroh relays serve exclusively for TLS handshake signaling, STUN, and NAT hole-punching, dropping connections that fail to upgrade to direct UDP within 4 seconds and incrementing `lemmarium_p2p_relay_only_rejected_total`.

---

## 3. 16-Level Goal Trees, Anti-MEV Commits & Mode-2 Cross-Route Attribution

```mermaid
flowchart TB
    G["Parent Goal G (Bounty Pool P)"]
    G --> R1["Decomposition Route R1<br/>Bridge 10% · Subgoal A 45% · Subgoal B 45%"]
    G --> Direct["Carol's Direct Proof<br/>(depends on Bob's Lemma A)"]
    R1 --> A["Subgoal A (Proved by Bob)"]
    R1 --> B["Subgoal B (Open)"]
    A -.->|"Effective Dependency Hit D_win"| Direct
    Direct -->|"Mode-2 Cross-Route Credit 45%"| A
```

1. **Composable Decomposition (`0x22 GOAL_DECOMPOSE`)**: Any researcher can decompose a hard goal $P$ into $2 \dots 32$ subgoals $Q_1, \dots, Q_m$ together with a Lean-verified curried bridge theorem $Q_1 \to \dots \to Q_m \to P$. Weights must sum strictly to `10,000 bps`, with up to **16 levels** of recursion.
2. **Front-Running Protection (`0x23 GOAL_COMMIT`)**: After solving a high-value bounty, first submit a hash commitment bound to your wallet and source digest, then reveal safely within a `10–360` block window. Timely reveals refund 100% of the commit deposit; abandoned squats forfeit the deposit into the goal's bounty pool.
3. **Mode-2 Cross-Route Attribution**: Even if a competitor bypasses your decomposition route and closes the parent goal directly, as long as their effective dependency closure $D_{\text{win}}$ cites your proved sub-lemma, the state machine recursively attributes capped credit top-down in fixed-point arithmetic ($S = 10^{12}$) with exact `1 lemma` conservation—eliminating uncredited "bridge poaching."

---

## 4. Two-Layer Defense in Depth & `8 GiB` VPS-Friendly Design

Lean 4 supports metaprogramming and foreign calls, making unsandboxed execution of untrusted proofs unacceptable. Every verification job passes through two hard boundaries:

1. **Lexical Canonicalizer + Static Pre-Screen (`< 10 ms`)**: A stack-aware canonicalizer normalizes line endings, comments, and trailing whitespace while statically rejecting escape primitives such as `#eval`, `run_cmd`, `elab`, `macro`, `extern`, `unsafe`, and `import Lean`.
2. **Linux Hard Sandbox (`bwrap + lmr-seccomp-v1 + cgroup v2`)**:
   - `--unshare-all --die-with-parent` severs all network access (including host `127.0.0.1`) and writable host mounts;
   - The `lmr-seccomp-v1` syscall allowlist blocks kernel privilege escalation and dangerous syscalls;
   - `cgroup v2` hard-caps each verification lane at **`MemoryMax=6G` (`6,144 MiB` RSS)** and `TasksMax=48`.
3. **Single-Lane Serial Default (`node.json` `verifier.verify_lanes = 1`)**: Paired with a `512 MiB` default hot-cache cap, an ordinary **8 GiB RAM** Linux VPS keeps ample OS headroom even under maximum-weight proofs without concurrent OOM thrashing. Larger servers (16 GiB+) can explicitly raise `verifier.verify_lanes` in `node.json`.

---

## 5. Dispute Arbitration & In-Place Cut-DAG Healing

- **Three-Tier Cooling Periods**: Small bounties ($E < \theta_{\text{inst}}$) are covered by at least $2\times$ committee bond slashing and release in the same block; medium bounties ($\ge \theta_{\text{inst}}$) wait 10 blocks (~10 minutes) + DA confirmation; flagship bounties ($\ge 10{,}000\text{ QED}$) wait 60 blocks (~1 hour) + an independent external review pool gate.
- **5-of-4 Independent Review Court (`0x02 PROOF_CHALLENGE`)**: Anyone who spots an unsound acceptance or wrongful rejection can post a bond to convene a review court. Confirmed committee dishonesty permanently revokes the offending nodes and slashes 100% of their bonds (50% to the challenger, 50% burned).
- **In-Place Healing (`0x03 PROOF_PATCH`)**: If an upstream lemma is ever invalidated by a rare kernel bug, anyone worldwide can submit an acyclic, axiom-clean replacement proof whose `exported_decls_hash` matches byte-for-byte, restoring the entire downstream dependency subtree from `TAINTED` to `HEALED` in a single block.

---

## 6. Zero-ZK Permanent Archiving, Post-Quantum Security & Coinless Governance

- **Archive DA (DRG + Sloth-256)**: Source blobs are packed into `32 MiB` sectors sealed via node-ID-bound depth-robust graphs and sequential delay encoding; hot witnesses run `3 µs` stateless spot checks every 5 blocks to prove real physical retention—no ZK circuits or GPUs required.
- **Strict Data-Plane Separation**: `lemmarium-node` Public RPC exposes only 11 `O(1)` / bounded primary-key, peer-directory (`lmr_getPeers`), and range methods plus static sharded catalog bundles (`GoalBundle / StubBundle`); Admin RPC is bound strictly to `127.0.0.1` with a `0600` Bearer token. Public search and explorer UI traffic is served by the decoupled headless sidecar `lemmascan`.
- **Coinless 80% Blind-Tally Governance**: Protocol upgrades (LIPs) and emergency recovery count **1 active bonded node = 1 vote** (80% supermajority required), never weighted by token holdings, preventing capital capture of shared mathematical standards.
