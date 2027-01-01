# Node Operator & Staking Guide

This guide covers the complete production SOP for both Hot Validators and permanent Archive DA nodes: server sizing, read-only foundation installation, `doctor --bench` certification, `systemd` deployment, hot/cold-separated staking, graceful exit, and zero-downtime migration.

> **Using an Ops AI Copilot?** Load the compact [`skills/lemmarium-operator/SKILL.md`](#/skills/operator) directly into your deployment agent for exact CLI flags and hard safety guards.

---

## 1. Certified Platform & Hardware Sizing

> **Mandatory Platform Requirement (`SPEC-02 §2.2.1`)**: All consensus and verification nodes must run on **`x86_64-unknown-linux-gnu`** (recommended: **Ubuntu 26.04 LTS KVM VM** or **WSL2 `x86_64` Linux** with `[boot] systemd=true`).

| Node Role | CPU (`x86_64` high IPC) | RAM | Disk (NVMe SSD) | Memory & Lane Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Archive DA Node (Recommended Default)** | 2–8 cores | **8–16 GiB** (16 GiB if co-hosting `lemmascan`) | **50 GiB–1 TB+** | Permanently seals all `PASS` proof source blobs & dispute evidence into single-copy `256 MiB` `pack_*.sealed` packs (zero inode explosion); earns Archive DA pool rewards and powers local `lemmascan` source reads |
| **Hot Validator (Lightweight Mode)** | 2–8 cores | **8–16 GiB** (8 GiB floor) | **20–100 GiB** | Omit `--archive`; defaults to `verifier.verify_lanes = 1` (single serial lane `MemoryMax=6G`) + hard `≤ 1.5 GiB` LRU hot cache; only raise `verify_lanes` in `node.json` on `16+ GiB` servers |

### Storage Modes & Estimated Annual Disk Growth (`SPEC-03 §3.1`)

Both roles share **`~4 GiB` of read-only foundation** (`/opt/lemmarium`: Lean 4.36.0 toolchain `~1.8 GiB` + Stripped Mathlib v4.36.0 `~2.14 GiB`, downloaded once). Estimated annual growth for `/var/lib/lemmarium/data`:

| Mode | Init Flag | Storage Mechanism | Estimated Annual Growth |
| :--- | :--- | :--- | :--- |
| **Archive DA Node (Recommended Default)** | **With `--archive`** | Permanently retains all `PASS` source blobs & key challenge evidence as single-copy `256 MiB` (`8 × 32 MiB` Sector) DRG+Sloth-256 sealed packs (no redundant plaintext) | **Devnet / Early**: **1–5 GiB / yr**<br>**Steady Mainnet**: **~10 GiB / yr** (`5–20 GiB / yr`, ~`40` inodes/yr)<br>**Heavy Saturation**: `50–150 GiB / yr` |
| **Hot Validator (Lightweight Mode)** | **Without `--archive`** | Keeps only non-prunable state trees & active `Stub.lean`; hot cache hard-capped at **`≤ 1.5 GiB` LRU**, evicting old raw source & cold `.olean` automatically | **~0.5–1 GiB / yr** (hot cache flat at `≤ 1.5 GiB` + block headers `~0.4 GiB/yr` + `~30 MiB` per 100k active theorem stubs) |

**Dedicated Port Allocation (`31415` π-series, avoiding Ethereum `8545/8546/9000` & Prometheus `9100`)**:
- **Must allow inbound**: **UDP `31415`** (`iroh` QUIC BBRv3 P2P; the node kernel strictly rejects relayed data traffic—public relays serve only for STUN/NAT hole-punching signaling);
- **Never expose publicly**: `listen.admin` (`127.0.0.1:31417`) and `listen.metrics` (`127.0.0.1:31418`) in `config/node.json`;
- **Optional reverse-proxied exposure**: `listen.rpc` (`127.0.0.1:31416`; always front with rate-limited Caddy/Nginx if serving public RPC).

---

## 2. Install the Shared Read-Only Runtime (`install-node.sh`)

For **Linux `x86_64`** validators, Archive DA nodes, and LemmaScan sidecars (script fetched from [`deploy/scripts/install-node.sh`](https://github.com/lemmarium/lemmarium/blob/main/deploy/scripts/install-node.sh); binaries downloaded from GitHub Releases with SHA-256 verification and native `systemd` units):

```bash
# System-wide one-line install: /usr/local/bin/{lemmarium-node, lemmarium-cli, lemmascan}
# + shared verifier runtime /opt/lemmarium/{lean-v4.36.0, harness, foundation}
# + systemd unit templates /etc/systemd/system/{lemmarium-node.service, lemmascan.service}
curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-node.sh | sudo bash
```

> **Clean Three-Layer Decoupling**: `install-node.sh` **only installs read-only binaries, the shared foundation, and `systemd` unit files—it never touches `/var/lib/lemmarium`, never generates keys, never writes `node.json`, and never starts services.**
> - **Ubuntu 26.04 Proxy Note (`sudo-rs`)**: Ubuntu 26.04 ships Rust `sudo-rs`, which ignores `-E` and strips `http_proxy`/`https_proxy` (causing `579.5 MiB` Lean and `471.8 MiB` Mathlib downloads to bypass your proxy). Pass proxy variables explicitly with `sudo env`:
>   ```bash
>   curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-node.sh \
>     | sudo env http_proxy="$http_proxy" https_proxy="$https_proxy" HTTP_PROXY="$HTTP_PROXY" HTTPS_PROXY="$HTTPS_PROXY" bash
>   ```
> - Building from source: run `cargo build --release --locked --bin lemmarium-node --bin lemmarium-cli --bin lemmascan`, then `sudo bash deploy/scripts/install-node.sh --from-source .`.

---

## 3. Initialize, Certify (`doctor`), and Start (`systemd`)

### 3.1 Single-Command Instance Init (`/var/lib/lemmarium`: `config/`, `keys/`, `data/`)

> **Understand the Two Keys First**:
> 1. **Reward Wallet Address (64-hex `wallet_id`)**: Run `lemmarium-cli wallet new` on a cold/local machine (or an unprivileged Devnet user) to obtain the public 64-char lowercase hex `Wallet:` ID. **Only pass that 64-char address to `--reward-wallet`—never upload `wallet.json` private keys to a production validator server.**
> 2. **Node Identity Key (`/var/lib/lemmarium/keys/node.key.json`)**: Handles consensus & P2P identity; automatically generated by `lemmarium-node init` on the server with `0600` permissions.

`lemmarium-node init` **is purely offline/static—it never connects to P2P peers or starts the daemon**: it provisions `/var/lib/lemmarium/{config,keys,data}`, downloads and SHA-256 verifies `SHA256SUMS.txt`, genesis artifacts, and `bootstrap.toml` from `https://r2.lemmarium.org/networks/<network>/` (or local `--genesis-dir`), writes `config/node.json` (with `bundles.export_on_start = true`), preserves any existing `keys/node.key.json` or generates a fresh `0600` key, exports zero-secret `config/node.pub.json`, and sets `lemmarium:lemmarium` ownership:

```bash
# Includes `--archive` by default (Archive DA node); omit `--archive` to run a lightweight Hot Validator
# `--reward-wallet` is strictly required (all-zero burn address is rejected); wrap with `sudo env http_proxy=...` if behind a proxy
sudo lemmarium-node init \
  --network devnet \
  --reward-wallet <YOUR_64_HEX_COLD_WALLET_ID> \
  --archive
```

### 3.2 Offline Certification & Service Startup

```bash
# Auto-discovers /opt/lemmarium/{lean-v4.36.0, harness, foundation}; require `Result: READY` and ≤ 2,449 ms/CU
sudo lemmarium-node doctor --bench

# Enable and start the daemon (connects via config/bootstrap.toml and syncs to tip)
sudo systemctl enable --now lemmarium-node
sudo journalctl -u lemmarium-node -f

# Re-verify the shared Mathlib foundation offline anytime:
python3 /opt/lemmarium/harness/tools/install_foundation.py --verify-only --dest /opt/lemmarium/foundation
```

### 3.3 Fast Cold Sync for Hot Validators (`--sync-mode checkpoint`, Optional)

Default full replay (`--sync-mode full`) uses page-batched SQLite commits and AIMD adaptive `0x74` paging (ramping up to `64` blocks/page on clean links and smoothly stepping down to `8/4` blocks/page on lossy WAN links without timeout stalls). If you run a **Hot Validator (without `--archive`)** over a high-loss transcontinental link or on a mature chain, you can enable **trusted checkpoint snapshot sync**—downloading and zero-trust verifying the latest `StateSnapshot` (plus `StubBundle`) over HTTPS before catching up only the trailing delta blocks over P2P (~**10–15 s** end-to-end even over a 20%-loss WAN link):

> **Constraint**: Archive DA nodes (`--archive`) must remain on `--sync-mode full` to retain complete historical block bodies and DA shards; combining `--archive` with `--sync-mode checkpoint` fails closed at startup.

1. **Cross-check the latest checkpoint anchor `<HEIGHT>:<MANIFEST_SHA256>`** across independent sources (public RPC, LemmaScan, or your own existing node—never blindly trust a single unknown peer):
   ```bash
   curl -s -X POST https://devnet-api.lemmarium.org/ \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"lmr_getBundleManifest","params":{"kind":"state"}}'
   ```
   Copy `result.height` and `result.manifest_sha256`.

2. **Add the checkpoint settings to `/var/lib/lemmarium/config/node.json`** (or pass `--sync-mode checkpoint --trusted-checkpoint <HEIGHT>:<SHA256> [--checkpoint-url <URL>]` on the CLI):
   ```json
   {
     "sync_mode": "checkpoint",
     "trusted_checkpoint": "<HEIGHT>:<MANIFEST_SHA256>"
   }
   ```
   - `checkpoint_url` is optional: when omitted, `lemmarium-node` automatically uses `default_rpc_urls` from `config/bootstrap.toml` in order; set `"checkpoint_url": "https://..."` to pin your own archive RPC or mirror (`https://` is strictly enforced on Testnet and Mainnet).
   - **Fail-closed & restart-idempotent**: any 1-bit tamper, JMT/signature mismatch, HTTP 3xx redirect, or fetch error aborts startup **without silently falling back to full sync**. Once local SQLite reaches `>= <HEIGHT>`, subsequent restarts automatically skip snapshot download.

> **Unbonded Observer Sync & Mainnet Sentry Layering**: Before submitting `bond` in Section 4, the node runs in **full-sync read-only observer mode**—you can test the sandbox, query local RPC, or restart/reinstall freely with **zero impact** on network block production. On Mainnet, pre-bond catch-up and external explorer reads go through public Archive/Sentry frontends while core validators peer directly with the bonded roster, combining smooth catch-up-before-bond onboarding with core DDoS isolation.

### Routine Health Checks

```bash
# Probe script (defaults to http://127.0.0.1:31416; ready for cron or alerting)
bash deploy/scripts/healthcheck.sh \
  --data-dir /var/lib/lemmarium/data \
  --min-peers 1 --min-height 1

# Query local loopback Admin RPC (auto-discovers 127.0.0.1:31417 and webui.token)
sudo lemmarium-cli admin info
sudo lemmarium-cli admin peers

# Point lemmarium-cli on the node host to local Public RPC (127.0.0.1:31416):
lemmarium-cli network local   # Switch back to public Devnet RPC: lemmarium-cli network devnet
```

---

## 4. Permissionless Staking & Joining (`0x11 NODE_BOND`)

`0x11 NODE_BOND` is an atomic dual-signed ledger transaction: the **funding wallet** signs to lock the `≥ 25 QED` economic bond while the payload embeds a `NodeRegisterSpec` signed by the **running node's private key** (including node identity signature and BLS PoP, preventing spoofing and reward hijacking).

> **Production Security Red Line (Testnet / Mainnet)**: Never upload a `wallet.json` holding real funds onto an internet-facing validator server!

Wait until the node has caught up to the network tip and your funding wallet holds **`≥ 26 QED`** (`25 QED` bond + modest fees):

- **Devnet One-Shot Join** (protocol faucet is rate-limited to `1 QED` / address / 60s block—either request a `26 QED` transfer from the coordinator or run `for i in $(seq 1 26); do lemmarium-cli faucet --wait; done`):
  ```bash
  # Note: `sudo` switches `$HOME` to `/root`, so explicitly pass `-k "$HOME/.lemmarium/wallet.json"`
  # Include `--archive` if initialized with `--archive` in Section 3; omit for a Hot Validator
  sudo lemmarium-cli bond \
    --rpc http://127.0.0.1:31416 \
    -k "$HOME/.lemmarium/wallet.json" \
    --archive
  ```
- **Testnet / Mainnet Hot/Cold-Separated Registration** (`25 QED` genesis floor; wallet keys never touch the server):

```bash
# Step 1 (on the validator server): sign a zero-secret registration voucher `reg.json`
# Use `--archive true` for Archive DA nodes, or `--archive false` for Hot Validators
sudo lemmarium-cli admin sign-register \
  --funder "<FUNDER_WALLET_ID>" \
  --reward-wallet "<REWARD_WALLET_ID>" \
  --archive true \
  --out /tmp/reg.json

# Step 2: Copy /tmp/reg.json back to your local machine holding wallet.json

# Step 3 (on your local wallet machine): submit 0x11 NODE_BOND (uses active network RPC & bond floor)
# For Mainnet, first run once: lemmarium-cli network mainnet
lemmarium-cli node-bond \
  --reg-spec ./reg.json \
  --wait
```

Once included, the node joins the active roster for block production and verification committees (Devnet smoothly scales `1/1 → 2/2 → 2/3 → 3/4 → 4/5`) and reaches full maturity after 1 continuous Epoch online. All block, verification, and archive rewards settle directly to `--reward-wallet`, decoupled from hot node identity.

---

## 5. Graceful Leave, Runtime Changes & Devnet Progressive BFT Discipline

Before taking a validator offline, migrating hardware, or reclaiming your `25 QED` bond, **always issue a graceful leave first**:

```bash
# Initiate graceful exit (stops new committee scheduling; bond refunds to reward_wallet after 1 Epoch unlock)
sudo lemmarium-cli admin leave

# Cancel a pending exit or toggle Archive DA advertisement live via heartbeat:
sudo lemmarium-cli admin heartbeat --archive true
```

> **Devnet Progressive BFT Scaling & the `2/2` Caution**:
> - A Devnet with `allow_single_node_bootstrap = true` can scale bidirectionally across `1 ↔ 2 ↔ 3 ↔ 4 ↔ 5+` seats as long as remaining seats still meet quorum (Testnet/Mainnet hard-lock `min_seats = 4`).
> - **Watch out for `W = 2` (`2/2` quorum)**: When only 2 validators are active, shutting down the second node or wiping `keys/node.key.json` **without running `admin leave` first** leaves the remaining node unable to reach `2/2`, halting block production. Finish host tuning before bonding, and bring at least 3 nodes online quickly to enter `2/3` fault-tolerant quorum.

---

## 6. Hardware Upgrades & Server Migration (Two Options)

In Lemmarium, **`node_id` represents only a live machine's network identity and 24-hour online maturity**—it holds zero QED (all rewards flow to `reward_wallet`). Always prefer **Option A** when upgrading servers.

### Option A (Recommended): Zero-Downtime Cold Replacement with a Fresh `node_id`

- **Advantages**: **0% double-sign risk, zero downtime**, cleanest production posture;
- **Prerequisite**: Temporarily stage a second `25 QED` bond (the old bond automatically refunds 24 h after exit).

Procedure:
1. Provision the new server, install the foundation, pass `doctor --bench`, and sync to tip with a brand-new `node.key.json`;
2. Bond the new node via Section 4's hot/cold `admin sign-register` → `node-bond --reg-spec`;
3. Wait **24 hours** for full maturity (and initial sector sealing if running Archive DA);
4. Log into the **old server**, run `admin leave`, and decommission it once the old bond automatically refunds after 24 h.

### Option B: Cold In-Place Migration Retaining `node_id` (Only When a Second Bond Is Unavailable)

> **Fatal Red Line**: NEVER run two machines with the same `keys/node.key.json` simultaneously! Double-signing the same height/round (`0x66 DOUBLE_SIGN_REPORT`) permanently slashes 100% of the bond and blacklists the node.

Follow this sequence strictly:
1. **Completely stop and disable the service on the old host** and verify zero running processes:
   ```bash
   sudo systemctl disable --now lemmarium-node
   pgrep -a lemmarium-node   # MUST return empty output!
   ```
2. **Wait at least 2 full block periods (`≥ 2 minutes`)** so any in-flight BFT votes or committee timers expire;
3. **Copy the complete state directory** (every file matters—especially **`consensus.wal`**, which prevents post-restart double-signing):
   - `keys/node.key.json` (preserve `0600` permissions)
   - `consensus.wal`
   - `state.sqlite` (together with `-wal` / `-shm`)
   - `archive/` (for Archive DA nodes)
4. Restore ownership and permissions on the new host (`chown -R lemmarium:lemmarium`, `chmod 0600 keys/node.key.json`), pass `doctor --bench`, then start `lemmarium-node`;
5. **Immediately destroy `keys/node.key.json` on the old host (`shred -u`)** to eliminate accidental restart risk.

---

## 7. Genesis Coordinator Reference: Devnet & Zero-Key Ceremony (`lemmarium-genesis`)

Operators joining an existing network **never need to run** `lemmarium-genesis`. This section is solely for coordinators bootstrapping a brand-new chain from block 0.

### 7.1 One-Command Devnet Genesis (Single-Node Progressive or `--nodes 4` Cluster)
> **Never run `--out ./devnet-out` inside a git checkout**, so isolated `keys/seed-*.key.json` files cannot accidentally remain in a working tree.

```bash
# Default 1-node mainnet-aligned Devnet (--reward-wallet is required and rejects all-zero; auto-embeds sibling lemmarium-genesis-goals/manifest.toml)
# Append `--nodes 4 --archives 2` for a multi-host 3/4 BFT drill
lemmarium-genesis devnet \
  --entrypoint devnet-n0.lemmarium.org \
  --reward-wallet <COORDINATOR_64_HEX_COLD_WALLET_ID> \
  --out ./devnet-out

# Mandatory verification of SHA256SUMS.txt, CBOR/JSON parity, and zero-secret hygiene before uploading to R2 `networks/devnet/`
lemmarium-genesis verify ./devnet-out/public
```
- Upload only the 6 zero-secret public files under `./devnet-out/public/` to object storage (R2);
- Place `./devnet-out/keys/seed-0.key.json` onto `seed-0` at `/var/lib/lemmarium/keys/node.key.json` (`0600`), then run `lemmarium-node init --network devnet --reward-wallet <64_HEX_ID> --archive`.

### 7.2 Testnet / Mainnet Zero-Secret Multi-Party Ceremony (`lemmarium-genesis ceremony`)
Coordinators must never generate private keys on behalf of operators (`ceremony` enforces code-level bans on `--generate-keys` for both `testnet` and `mainnet`, and bans `[devnet_overrides]` on `mainnet`):
1. **Each genesis operator (≥ 4 parties) generates keys locally and exports a zero-secret public file**:
   ```bash
   sudo lemmarium-node keygen \
     --name val-0 \
     --reward-wallet <OPERATOR_64_HEX_COLD_WALLET_ID> \
     --archive \
     --direct-addr n0.testnet.lemmarium.org:31415 \
     --out-pub ./val-0.pub.json
   ```
2. **The coordinator collects `*.pub.json`, writes `network-spec.toml`, compiles, and verifies**:
   ```toml
   network = "testnet"   # or "mainnet"
   genesis_seed = "sha256:<32_BYTE_JOINTLY_WITNESSED_SEED_HEX>"
   initial_foundation = "mathlib-v4.36.0"
   mathlib_manifest_sha256 = "sha256:d6eb8e7211d2fe816e2fda3b84ad374cdcf4b90827a6a6829cf46e39619d5c8e"
   allow_public_iroh_relays = true
   iroh_relays = []
   default_rpc_urls = ["https://testnet-api.lemmarium.org"]
   mathlib_mirrors = ["https://r2.lemmarium.org/mathlib/v4.36.0/"]
   goals_manifest = "../lemmarium-genesis-goals/manifest.toml"

   [[nodes]]
   name = "val-0"
   pubkey_file = "operators/val-0.pub.json"
   # ... at least 4 [[nodes]] entries
   ```
   ```bash
   lemmarium-genesis ceremony --spec ./network-spec.toml --out ./testnet-public
   lemmarium-genesis verify ./testnet-public
   ```
3. Publish the public bundle to R2 and announce the `Genesis Hash`. Each operator initializes with `sudo lemmarium-node init --network testnet --genesis-hash <HASH> --reward-wallet <OWN_ID> --archive` (preserving existing `keys/node.key.json`) and starts their service; once ≥ 3/4 come online, block 1 is produced automatically.
