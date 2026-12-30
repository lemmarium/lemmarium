---
name: lemmarium-operator
description: Production node operations for Lemmarium validators and Archive DA nodes — verify Linux x86_64 host and 6 GiB sandbox via doctor --bench, install Stripped Mathlib v4.36.0 foundation, deploy lemmarium-node with systemd, onboard permissionlessly via hot-cold 0x11 NODE_BOND, gracefully exit with admin leave, and execute zero-downtime server migrations safely without double-signing.
---

# Lemmarium Node Operator Skill (`lemmarium-operator`)

Use this skill when **installing, validating, staking/onboarding, monitoring, gracefully exiting, or migrating** a `lemmarium-node` validator or Archive DA node.

## Hard Rules (Never Violate)

1. **NEVER run two nodes with the same `keys/node.key.json` simultaneously.** Double-signing (`0x66`) permanently slashes the node's bond and blacklists the `node_id`.
2. **NEVER store a funded wallet's `wallet.json` private key on a public validator VPS.** Always use hot-cold separation: sign `reg.json` on the node via loopback Admin RPC, then submit `node-bond --reg-spec reg.json` from a separate wallet machine.
3. **NEVER expose `--admin-listen` (`127.0.0.1:8546`) or `<data_dir>/webui.token` (`0600`)** off loopback.
4. **Keep `--verify-lanes 1` (serial default) on 8 GiB RAM servers.** Each Lean 4.36.0 sandbox lane enforces `MemoryMax=6G` (`6,144 MiB` RSS) alongside the `512 MiB` default hot cache; only raise `--verify-lanes` explicitly on `16+ GiB` hosts.
5. **Consensus checkers MUST run on `x86_64-unknown-linux-gnu`** (Ubuntu 22.04/24.04, Debian 12/13, or WSL2 `x86_64` with `systemd=true`).

---

## Hot Path 1: Host Requirements, Dependencies & Foundation Install

Minimum host profile:
- **Hot Validator**: `x86_64` Linux, 2–4+ fast cores (`≤ 2,449 ms/CU`), **≥ 8 GiB RAM**, 30–100 GiB NVMe SSD.
- **Archive DA Node**: 4–8 cores, 8–16 GiB RAM (16 GiB recommended if co-hosting `lemmascan`), 250 GiB–1 TB+ NVMe SSD.

```bash
# 1. Install OS sandbox & archive dependencies (Ubuntu / Debian)
sudo apt-get update && sudo apt-get install -y bubblewrap zstd python3 curl build-essential pkg-config libssl-dev

# 2. Install Lean 4.36.0 toolchain (via elan) & build Rust binaries from repo
curl https://elan.lean-lang.org/elan-init.sh -sSf | sh -s -- -y --default-toolchain leanprover/lean4:v4.36.0
cargo build --release --locked --bin lemmarium-node --bin lemmarium-cli

# 3. Atomically install & verify Stripped Mathlib v4.36.0 foundation bundle
python3 ./harness/tools/install_foundation.py \
  --source /path/or/https/lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst \
  --expected-sha256 "$TARBALL_SHA256" \
  --expected-manifest-sha256 "$MATHLIB_MANIFEST_SHA256" \
  --dest /var/lib/lemmarium/foundation

# 4. Run full hardware, bwrap+seccomp, cgroup v2, Lean 4.36.0, and single-core benchmark check
./target/release/lemmarium-node doctor \
  --network "$NETWORK" \
  --data-dir /var/lib/lemmarium/data \
  --foundation-dir /var/lib/lemmarium/foundation \
  --bench
# -> MUST print `Result: READY` and single-core speed `<= 2,449 ms/CU`
```

> Official `v4.36.0` foundation bundle size: `471.8 MiB` compressed `.tar.zst` → `2.14 GiB` uncompressed (`36,583` files, zero `.olean.private`). Re-verify anytime with `install_foundation.py --verify-only --dest /var/lib/lemmarium/foundation`.

---

## Hot Path 2: Deploy & Start `lemmarium-node`

### Option A: One-command `systemd` installer (recommended)

```bash
# System-wide service (creates `lemmarium` user, /etc/lemmarium/node.env, hardened unit)
sudo bash deploy/scripts/install_node.sh \
  --mode system \
  --network "$NETWORK" \
  --node-bin ./target/release/lemmarium-node \
  --harness-dir ./harness \
  --foundation-tarball ./lemmarium-foundation-mathlib-v4.36.0-x86_64-linux.tar.zst \
  --archive   # omit --archive for a standard Hot Validator
```

Copy network bundle files (`genesis.cbor`, `genesis-goals.cbor.zst`, `bootstrap.toml`) into `/etc/lemmarium/`, review `/etc/lemmarium/node.env`, open **UDP `9000`** in firewall, and start:

```bash
sudo systemctl enable --now lemmarium-node
sudo journalctl -u lemmarium-node -f
```

### Option B: Direct CLI invocation (reference flags)

```bash
lemmarium-node \
  --network "$NETWORK" \
  --data-dir /var/lib/lemmarium/data \
  --genesis /etc/lemmarium/genesis.cbor \
  --genesis-goals /etc/lemmarium/genesis-goals.cbor.zst \
  --bootstrap /etc/lemmarium/bootstrap.toml \
  --bind 0.0.0.0:9000 \
  --verifier sandbox \
  --foundation-dir /var/lib/lemmarium/foundation \
  --verify-lanes 1 \
  --use-bwrap --use-cgroup \
  --rpc-listen 127.0.0.1:8545 \
  --admin-listen 127.0.0.1:8546 \
  --metrics-listen 127.0.0.1:9100 \
  --preflight
# Add `--archive --serve-catalog --serve-snapshots` for an Archive DA + bundle-serving node
```

### Health & Sync Verification

```bash
bash deploy/scripts/healthcheck.sh \
  --rpc-url http://127.0.0.1:8545 \
  --data-dir /var/lib/lemmarium/data \
  --min-peers 1 --min-height 1

lemmarium-cli admin \
  --admin-rpc http://127.0.0.1:8546 \
  --token-file /var/lib/lemmarium/data/webui.token \
  info
```

---

## Hot Path 3: Permissionless Onboarding (`0x11 NODE_BOND`, Hot-Cold Flow)

Wait until the node has **fully synced to chain tip** (`healthcheck.sh` / `admin info` height matches network tip), then bond (`25 QED` genesis floor) without ever placing wallet private keys on the node:

```bash
# Step 1 (ON NODE): Sign node identity & BLS PoP into public `reg.json`
lemmarium-cli admin \
  --admin-rpc http://127.0.0.1:8546 \
  --token-file /var/lib/lemmarium/data/webui.token \
  sign-register \
  --funder "$FUNDER_WALLET_ID" \
  --reward-wallet "$REWARD_WALLET_ID" \
  --archive false \
  --out /tmp/reg.json

# Step 2: Copy `/tmp/reg.json` (contains zero private keys) to your wallet machine

# Step 3 (ON WALLET MACHINE): Submit 0x11 NODE_BOND (auto-uses required bond floor)
lemmarium-cli node-bond \
  --rpc "$PUBLIC_RPC" \
  --key ~/.lemmarium/wallet.json \
  --reg-spec ./reg.json \
  --wait
```

- New nodes enter active consensus/verification eligibility at the next epoch after bonding and achieve full maturity after 24h (`1,440` blocks) online.
- To top up bond later: `lemmarium-cli node-bond --rpc "$RPC" --key wallet.json --node-id "$NODE_ID" --amount <LEMMA> --wait`.

---

## Hot Path 4: Graceful Exit (`admin leave`) & Archive Toggle

```bash
# Request graceful exit (stops new committee assignments; bond refunds to reward_wallet after 24h lock)
lemmarium-cli admin \
  --admin-rpc http://127.0.0.1:8546 \
  --token-file /var/lib/lemmarium/data/webui.token \
  leave

# Cancel a deferred leave OR toggle archive capability on-chain via heartbeat
lemmarium-cli admin \
  --admin-rpc http://127.0.0.1:8546 \
  --token-file /var/lib/lemmarium/data/webui.token \
  heartbeat --archive true
```

---

## Hot Path 5: Server Migration (Hardware Upgrade / Host Swap)

### Plan A (RECOMMENDED): Zero-Downtime Cold Swap with New `node_id`

Zero risk of double-signing and zero downtime; `node_id` only tracks active liveness/maturity (24h) and never holds liquid rewards (which go to your `reward_wallet`):

1. Provision the new server (`doctor --bench` → `READY`), install foundation, and sync `lemmarium-node` to tip with a **fresh** `node.key.json`.
2. Onboard the new node via **Hot Path 3** (`admin sign-register` → `node-bond --reg-spec`, temporarily locking a second `25 QED` bond).
3. Wait **24h** (`1,440` blocks) for the new node to reach full maturity (and if Archive DA, let `admin seal-sectors` seal initial sectors).
4. On the **old** server, run `admin leave`, wait 24h for the old `25 QED` bond to refund to `reward_wallet`, then decommission the old server.

### Plan B: Same-Identity Migration (Only If Reusing `node_id` Is Strictly Required)

1. **STOP & DISABLE the old node first** and verify zero running processes:
   ```bash
   sudo systemctl disable --now lemmarium-node
   pgrep -a lemmarium-node   # MUST return empty!
   ```
2. **Wait at least 2 full block intervals (`≥ 2 minutes`)** so all in-flight BFT/committee timers drain.
3. Move (NEVER leave active copies on the old host!) the complete data directory:
   - `keys/node.key.json` (`0600`)
   - `consensus.wal` (**CRITICAL**: prevents same-height/round double-signing on restart!)
   - `state.sqlite` (+ `-wal` / `-shm` if present) and `archive/` (if Archive DA)
4. Verify permissions (`chown -R lemmarium:lemmarium`, `chmod 0600 keys/node.key.json`), run `doctor --bench` on the new host, and start `lemmarium-node`.
5. **Shred/delete `keys/node.key.json` on the old host immediately** so it can never be accidentally restarted.

---

## Cold-Path Pointers (Read Only When Needed)

- **Multi-Party Genesis Ceremony (`keygen` + `init-network`)**: `deploy/OPERATOR-QUICKSTART.md` §3 and `deploy/devnet/devnet-4node-template.toml`.
- **LemmaScan Explorer Sidecar, Caddy TLS & Prometheus Alerts**: `deploy/EXPLORER-AND-MONITORING.md`, `deploy/caddy/Caddyfile.example`, `deploy/prometheus/`.
- **Admin Utilities (`peers`, `export-bundle`, `seal-sectors`)**: `lemmarium-cli admin --help` and `crates/lemmarium-cli/src/commands/admin.rs`.
- **Layer-3 Emergency Social Recovery (`recovery.toml`) & LIP Governance**: `specs/SPEC-04-OPS-GOVERNANCE.md` §4–5.
- **Full Node Flags & Storage/Sync Spec**: `crates/lemmarium-node/src/node_cli/mod.rs` and `specs/SPEC-03-SYNC-STORAGE-RPC.md`.
