---
name: lemmarium-operator
description: Production node operations for Lemmarium validators and Archive DA nodes — verify Ubuntu 26.04 LTS x86_64 host and 6 GiB sandbox via doctor --bench, install Stripped Mathlib v4.36.0 foundation, configure direct-path-only P2P/RPC ports (31415–31418), deploy lemmarium-node with init-devnet/setup.sh/systemd, onboard via Devnet bond or hot-cold 0x11 NODE_BOND, gracefully exit with admin leave, and execute zero-downtime server migrations safely without double-signing.
---

# Lemmarium Node Operator Skill (`lemmarium-operator`)

Use this skill when **installing, validating, staking/onboarding, monitoring, gracefully exiting, or migrating** a `lemmarium-node` validator or Archive DA node.

## Hard Rules (Never Violate)

1. **NEVER run two nodes with the same `keys/node.key.json` simultaneously.** Double-signing (`0x66`) permanently slashes the node's bond and blacklists the `node_id`.
2. **NEVER store a funded wallet's `wallet.json` private key on a public production validator VPS.** On Testnet/Mainnet, always use hot-cold separation (`admin sign-register` → `node-bond --reg-spec`); single-host `lemmarium-cli bond` is for Devnet convenience only.
3. **NEVER expose `--admin-listen` (`127.0.0.1:31417`), `--metrics-listen` (`127.0.0.1:31418`), or `<data_dir>/webui.token` (`0600`)** off loopback.
4. **Keep `--verify-lanes 1` (serial default) on 8 GiB RAM servers.** Each Lean 4.36.0 sandbox lane enforces `MemoryMax=6G` (`6,144 MiB` RSS) alongside the `512 MiB` default hot cache; only raise `--verify-lanes` explicitly on `16+ GiB` hosts.
5. **Consensus checkers MUST run on `x86_64-unknown-linux-gnu`** (recommended baseline: **Ubuntu 26.04 LTS** KVM or WSL2 `x86_64` with `systemd=true`).
6. **Direct-path-only P2P (`UDP 31415`)**: `DirectPathOnlyHook` strictly forbids transmitting application data over iroh relays (relays are permitted ONLY for TLS/STUN/NAT hole-punching signaling). Always open **UDP `31415`** and keep `lemmarium_p2p_relay_only_rejected_total == 0`.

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

# 3. Atomically install & verify Stripped Mathlib v4.36.0 foundation from official R2 mirror
#    (https://r2.lemmarium.org/mathlib/v4.36.0/ — auto-verifies pinned tarball SHA-256 & 36,583-file Merkle root;
#     pass --source /local/file.tar.zst for offline install)
python3 ./harness/tools/install_foundation.py --dest /var/lib/lemmarium/foundation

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

### Option A: One-command offline kit installer (Devnet) or `systemd` installer

```bash
# If installing from a packaged offline kit (`pack_devnet_kit.sh`):
tar -xf lemmarium-devnet1-kit.tar && cd lemmarium-devnet1-kit
sudo ./setup.sh --key ../seed-1.key.json --archive   # omit --archive for Hot Validator

# Or from a source checkout (`install_node.sh` auto-fetches & verifies foundation from r2.lemmarium.org if omitted):
sudo bash deploy/scripts/install_node.sh \
  --mode system \
  --network "$NETWORK" \
  --node-bin ./target/release/lemmarium-node \
  --cli-bin ./target/release/lemmarium-cli \
  --harness-dir ./harness \
  --archive   # omit --archive for a standard Hot Validator
```

Copy network bundle files (`genesis.cbor`, `genesis.json`, `genesis-goals.cbor.zst`, `bootstrap.toml` — supports DNS `hostname:31415` entrypoints) into `/etc/lemmarium/`, review `/etc/lemmarium/node.env`, open **UDP `31415`** in firewall, and start:

```bash
sudo systemctl enable --now lemmarium-node
sudo journalctl -u lemmarium-node -f
```

### Option B: Direct CLI invocation (reference flags; dedicated π port series `31415–31418`)

```bash
lemmarium-node \
  --network "$NETWORK" \
  --data-dir /var/lib/lemmarium/data \
  --genesis /etc/lemmarium/genesis.cbor \
  --genesis-goals /etc/lemmarium/genesis-goals.cbor.zst \
  --bootstrap /etc/lemmarium/bootstrap.toml \
  --bind 0.0.0.0:31415 \
  --verifier sandbox \
  --foundation-dir /var/lib/lemmarium/foundation \
  --verify-lanes 1 \
  --use-bwrap --use-cgroup \
  --rpc-listen 127.0.0.1:31416 \
  --admin-listen 127.0.0.1:31417 \
  --metrics-listen 127.0.0.1:31418 \
  --preflight
# Add `--archive --serve-catalog --serve-snapshots` for an Archive DA + bundle-serving node
```

### Health & Sync Verification

```bash
# healthcheck.sh defaults to http://127.0.0.1:31416; `lemmarium-cli admin` auto-detects 127.0.0.1:31417 & webui.token
# Note: `lemmarium-cli` public RPC defaults to `devnet` (https://devnet.lemmarium.org);
# run `lemmarium-cli network local` on a validator host to target local http://127.0.0.1:31416 by default.
bash deploy/scripts/healthcheck.sh \
  --data-dir /var/lib/lemmarium/data \
  --min-peers 1 --min-height 1

sudo lemmarium-cli admin info
sudo lemmarium-cli admin peers
```

---

## Hot Path 3: Permissionless Onboarding (`0x11 NODE_BOND`)

Wait until the node has **fully synced to chain tip** (`healthcheck.sh` / `admin info` height matches network tip):

- **Devnet single-host one-liner**: `sudo lemmarium-cli bond` (add `--archive` for Archive DA; uses default `~/.lemmarium/wallet.json` and auto-detected `webui.token`).
- **Testnet / Mainnet production hot-cold flow** (`25 QED` genesis floor; zero wallet private keys on validator VPS):

```bash
# Step 1 (ON NODE): Sign node identity & BLS PoP into public `reg.json`
sudo lemmarium-cli admin sign-register \
  --funder "$FUNDER_WALLET_ID" \
  --reward-wallet "$REWARD_WALLET_ID" \
  --archive false \
  --out /tmp/reg.json

# Step 2: Copy `/tmp/reg.json` (contains zero private keys) to your wallet machine

# Step 3 (ON WALLET MACHINE): Submit 0x11 NODE_BOND (switch via `lemmarium-cli network mainnet` for Mainnet; auto-uses bond floor & default wallet)
lemmarium-cli node-bond \
  --reg-spec ./reg.json \
  --wait
```

- New nodes enter active consensus/verification eligibility at the next epoch after bonding and achieve full maturity after 24h (`1,440` blocks) online.
- To top up bond later: `lemmarium-cli node-bond --rpc "$RPC" --node-id "$NODE_ID" --amount <LEMMA> --wait`.

---

## Hot Path 4: Graceful Exit (`admin leave`) & Archive Toggle

```bash
# Request graceful exit (stops new committee assignments; bond refunds to reward_wallet after 24h lock)
sudo lemmarium-cli admin leave

# Cancel a deferred leave OR toggle archive capability on-chain via heartbeat
sudo lemmarium-cli admin heartbeat --archive true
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

- **One-Line Devnet Launch & Kit Packaging (`init-devnet` + `pack_devnet_kit.sh`)**: `lemmarium-node init-devnet --entrypoint <DOMAIN> --goals-dir deploy/devnet/goals` (auto-pins `mathlib-v4.36.0` manifest & `https://r2.lemmarium.org/mathlib/v4.36.0/` mirror) and `deploy/scripts/pack_devnet_kit.sh`.
- **Multi-Party Genesis Ceremony (`keygen` + `init-network`)**: `deploy/OPERATOR-QUICKSTART.md` §3 and `deploy/devnet/devnet-4node-template.toml`.
- **LemmaScan Explorer Sidecar, Caddy TLS & Prometheus Alerts**: `deploy/EXPLORER-AND-MONITORING.md`, `deploy/caddy/Caddyfile.example`, `deploy/prometheus/`.
- **Admin Utilities (`peers`, `export-bundle`, `seal-sectors`)**: `lemmarium-cli admin --help` and `crates/lemmarium-cli/src/commands/admin.rs`.
- **Layer-3 Emergency Social Recovery (`recovery.toml`) & LIP Governance**: `specs/SPEC-04-OPS-GOVERNANCE.md` §4–5.
- **Full Node Flags & Storage/Sync Spec**: `crates/lemmarium-node/src/node_cli/mod.rs` and `specs/SPEC-03-SYNC-STORAGE-RPC.md`.
