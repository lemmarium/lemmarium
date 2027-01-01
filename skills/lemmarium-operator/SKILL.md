---
name: lemmarium-operator
description: Production node operations for Lemmarium validators and Archive DA nodes — install shared read-only runtime via install-node.sh (/opt/lemmarium/{lean-v4.36.0, harness, foundation}), initialize clean 3-folder <home> via lemmarium-node init, verify via doctor --bench, run systemd or pure lemmarium-node --home, configure direct-path-only P2P/RPC ports (31415–31418), onboard via Devnet bond or hot-cold 0x11 NODE_BOND, gracefully exit with admin leave, and execute zero-downtime server migrations safely without double-signing.
---

# Lemmarium Node Operator Skill (`lemmarium-operator`)

Use this skill when **installing, validating, staking/onboarding, monitoring, gracefully exiting, or migrating** a `lemmarium-node` validator or Archive DA node.

## Hard Rules (Never Violate)

1. **NEVER run two nodes with the same `keys/node.key.json` simultaneously.** Double-signing (`0x66`) permanently slashes the node's bond and blacklists the `node_id`.
2. **NEVER store a funded wallet's `wallet.json` private key on a public production validator VPS.** On Testnet/Mainnet, always use hot-cold separation (`admin sign-register` → `node-bond --reg-spec`); single-host `lemmarium-cli bond` is for Devnet convenience only.
3. **NEVER expose `listen.admin` (`127.0.0.1:31417`), `listen.metrics` (`127.0.0.1:31418`), or `<home>/data/webui.token` (`0600`)** off loopback.
4. **Keep `verifier.verify_lanes = 1` (serial default in `node.json`) on 8 GiB RAM servers.** Each Lean 4.36.0 sandbox lane enforces `MemoryMax=6G` (`6,144 MiB` RSS) alongside the `512 MiB` default hot cache (`storage.hot_cache_mib`); only raise `verifier.verify_lanes` explicitly in `node.json` on `16+ GiB` hosts.
5. **Consensus checkers MUST run on `x86_64-unknown-linux-gnu`** (recommended baseline: **Ubuntu 26.04 LTS** KVM or WSL2 `x86_64` with `systemd=true`).
6. **Direct-path-only P2P (`UDP 31415`)**: `DirectPathOnlyHook` strictly forbids transmitting application data over iroh relays (relays are permitted ONLY for TLS/STUN/NAT hole-punching signaling). Always open **UDP `31415`** and keep `lemmarium_p2p_relay_only_rejected_total == 0`.

---

## Hot Path 1: Install Shared Read-Only Runtime (`install-node.sh`)

Minimum host profile (shared `/opt/lemmarium` read-only runtime is `~4 GiB` once):
- **Archive DA Node (recommended default, `--archive`)**: 2–8 cores, 8–16 GiB RAM (16 GiB if co-hosting `lemmascan`), 50 GiB–1 TB+ NVMe SSD (`~1–5 GiB/yr` Devnet, `~10 GiB/yr` steady Mainnet / `~40 inodes/yr`, `50–150 GiB/yr` heavy load).
- **Hot Validator (omit `--archive`)**: `x86_64` Linux, 2–8 fast cores (`≤ 2,449 ms/CU`), **≥ 8 GiB RAM**, 20–100 GiB NVMe SSD (`≤ 1.5 GiB` hard-capped LRU hot cache + `~0.5–1 GiB/yr` headers & active stubs).

```bash
# System-wide read-only runtime installer: installs binaries (/usr/local/bin/{lemmarium-node,
# lemmarium-cli, lemmascan}), Lean 4.36.0, harness, R2 Stripped Mathlib v4.36.0 into `/opt/lemmarium/`,
# enables linger for `lemmarium` (cgroup v2), and installs both systemd units
# (`/etc/systemd/system/{lemmarium-node.service, lemmascan.service}`). NEVER touches `/var/lib/lemmarium`
# or starts any service.
curl -sSfL https://raw.githubusercontent.com/lemmarium/lemmarium/main/deploy/scripts/install-node.sh | sudo bash
# Ubuntu 26.04 uses `sudo-rs`, which ignores `-E`. Behind an HTTP proxy, pass proxy env explicitly:
#   curl -sSfL .../install-node.sh | sudo env http_proxy="$http_proxy" https_proxy="$https_proxy" HTTP_PROXY="$HTTP_PROXY" HTTPS_PROXY="$HTTPS_PROXY" bash
# Local source build alternative: `cargo build --release --locked --bin lemmarium-node --bin lemmarium-cli --bin lemmascan && sudo bash deploy/scripts/install-node.sh --from-source .`
```

> Official `v4.36.0` foundation bundle on `https://r2.lemmarium.org/mathlib/v4.36.0/`: `471.8 MiB` `.tar.zst` → `2.14 GiB` (`36,583` files, zero `.olean.private`). Re-verify anytime with `python3 /opt/lemmarium/harness/tools/install_foundation.py --verify-only --dest /opt/lemmarium/foundation`.

---

## Hot Path 2: Initialize `<home>`, Run `doctor --bench`, and Start (`lemmarium-node init`)

```bash
# 1. Initialize clean 3-folder `<home>` (`config/`, `keys/`, `data/`) — static setup ONLY, NEVER dials P2P or starts daemon:
#    Default `<home>`: `/var/lib/lemmarium` (root). `--reward-wallet <HEX64>` is REQUIRED (public 64-hex `wallet_id`
#    from `lemmarium-cli wallet new`, never private `seed_hex`). Default `--archive` for Archive DA; omit for Hot Validator.
#    Auto-fetches & SHA256SUMS-verifies public genesis from r2.lemmarium.org/networks/<net>/ (or --genesis-dir <DIR>),
#    writes `config/node.json` (`export_on_start: true`), creates/preserves `0600` `keys/node.key.json`, exports `config/node.pub.json`.
sudo lemmarium-node init --network "$NETWORK" --reward-wallet "$REWARD_WALLET" --archive   # omit --archive for Hot Validator

# 2. Run full offline readiness & single-core benchmark self-check (must print `Result: READY`):
sudo lemmarium-node doctor --bench

# 3. Start via systemd (or foreground `sudo lemmarium-node --home /var/lib/lemmarium`):
sudo systemctl enable --now lemmarium-node
sudo journalctl -u lemmarium-node -f
```

### Optional Fast Cold Sync for Hot Validators (`--sync-mode checkpoint`)

- **Hot Validators ONLY** (omit `--archive`; `--archive` + `--sync-mode checkpoint` fails closed because Archive DA nodes must retain full historical bodies/shards via `--sync-mode full`). Full sync uses page-batched SQLite commits + AIMD `0x74` paging (`16 → 64` on clean links, stepping down to `8/4` under packet loss).
- Cross-check `<HEIGHT>:<MANIFEST_SHA256>` from multiple independent sources (`POST /` `lmr_getBundleManifest({"kind":"state"})`, LemmaScan, or own node):
  ```bash
  curl -s -X POST https://devnet-api.lemmarium.org/ -H 'Content-Type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"lmr_getBundleManifest","params":{"kind":"state"}}'
  ```
- Configure in `<home>/config/node.json` (`"sync_mode": "checkpoint"`, `"trusted_checkpoint": "<HEIGHT>:<SHA256>"`, optional `"checkpoint_url": "https://..."`) OR CLI flags `--sync-mode checkpoint --trusted-checkpoint <H>:<SHA256> [--checkpoint-url <URL>]`.
- Defaults to `bootstrap.toml` `default_rpc_urls` when `checkpoint_url` is unset; enforces `https://` on Testnet/Mainnet (loopback `http://` allowed on Devnet only), refuses HTTP redirects, verifies all 4 JMT roots + lookback `FinalityCert` chain + best-effort `StubBundle` (`state_roots[1]`) atomically BEFORE opening P2P, fails closed on any mismatch (never falls back to full sync), and skips download idempotently on restart once `local_height >= <HEIGHT>`.

### Health & Sync Verification

```bash
# healthcheck.sh defaults to http://127.0.0.1:31416; `lemmarium-cli admin` auto-detects 127.0.0.1:31417 & webui.token
# Note: `lemmarium-cli` public RPC defaults to `devnet` (https://devnet-api.lemmarium.org);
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

- **Devnet single-host one-liner** (faucet mints `1 QED/block` vs `25 QED` bond floor, so fund `26 QED` first via coordinator transfer or 26× `faucet --wait`; pass `-k "$HOME/.lemmarium/wallet.json"` because `sudo` resets `$HOME` to `/root`):
  `sudo lemmarium-cli bond --rpc http://127.0.0.1:31416 -k "$HOME/.lemmarium/wallet.json" --archive` (omit `--archive` for Hot Validator).
- **Testnet / Mainnet production hot-cold flow** (`25 QED` genesis floor; zero wallet private keys on validator VPS):

```bash
# Step 1 (ON NODE): Sign node identity & BLS PoP into public `reg.json`
sudo lemmarium-cli admin sign-register \
  --funder "$FUNDER_WALLET_ID" \
  --reward-wallet "$REWARD_WALLET_ID" \
  --archive true \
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
# Request graceful exit (stops new committee assignments; bond refunds to reward_wallet after 1-epoch lock).
# CRITICAL on 2-node (`2/2`) Devnet: ALWAYS run `admin leave` before stopping or deleting `keys/node.key.json`, or the chain halts!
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

- **Standalone Coordinator Genesis Tool (`lemmarium-genesis`)**: run OUTSIDE the git repo so `keys/` never lands in git: `lemmarium-genesis devnet --entrypoint <DOMAIN> --reward-wallet <HEX64> --out ./devnet-out` (Mainnet-aligned `60s` block / `60`-block epoch, default 1-seed progressive BFT scaling `1/1 → 2/2 → 2/3 → 3/4 → 4/5`, auto-discovers `lemmarium-genesis-goals/manifest.toml`, outputs R2-ready `<out>/public/` with `SHA256SUMS.txt` + `lemmarium-genesis verify`); formal zero-private-key Testnet/Mainnet ceremony via `lemmarium-node keygen --out-pub` → `lemmarium-genesis ceremony` (full template in `site/src/content/04-operator-guide.md` §7).
- **LemmaScan Explorer Sidecar, Caddy TLS & Prometheus Alerts**: `site/src/content/05-explorer-guide.md`, `deploy/systemd/lemmascan.service`, `deploy/caddy/Caddyfile.example`, `deploy/prometheus/`.
- **Admin Utilities (`peers`, `export-bundle`, `seal-sectors`)**: `lemmarium-cli admin --help` and `crates/lemmarium-cli/src/commands/admin.rs`.
- **Layer-3 Emergency Social Recovery (`recovery.toml`) & LIP Governance**: `specs/SPEC-04-OPS-GOVERNANCE.md` §4–5.
- **Full Node Flags & Storage/Sync Spec**: `crates/lemmarium-node/src/node_cli/mod.rs` and `specs/SPEC-03-SYNC-STORAGE-RPC.md`.
