# LemmaScan Explorer API & Prometheus Monitoring Guide

Lemmarium separates public explorer queries and operator telemetry from the consensus node so public web traffic never competes with BFT, P2P, or Lean 4 verification.

## 1. Enable Prometheus `/metrics` on `lemmarium-node`

Starter configs created by `lemmarium-node config init` / `install-node.sh` already bind `listen.metrics` to loopback `127.0.0.1:31418` in `<home>/config/node.json`. Place `genesis.json` (or `genesis.cbor`), `genesis-goals.cbor.zst`, and `bootstrap.toml` in `/var/lib/lemmarium/config/` (or run `lemmarium-node join`) and start with a single flag:

```bash
lemmarium-node config init --home /var/lib/lemmarium --network devnet --archive
lemmarium-node --home /var/lib/lemmarium
```

Verify telemetry locally:

```bash
curl -s http://127.0.0.1:31418/metrics | grep -E '^lemmarium_(chain_height|active_roster_count|archive_sealed_sectors|p2p_connected_peers|p2p_peer_version_nodes|p2p_relay_only_rejected_total)'
```

Starter Prometheus scrape & alert rules are provided in `deploy/prometheus/prometheus.yml.example` and `deploy/prometheus/alerts.yml.example`.

## 2. Run the Headless `lemmascan` API Server

`lemmascan` connects to the local Archive DA node over loopback (`http://127.0.0.1:31416`), indexes structured chain state (blocks, txs, goals, active stubs, roster/archive status) into its own WAL SQLite database, and proxies immutable `lmr_getSource` reads through a bounded in-memory LRU cache (`source_cache_mb` in `lemmascan.json`).

```bash
# Generate starter declarative config (`source_cache_mb`, `rate_limit_rps`, `poll_interval_ms`, `faucet`)
lemmascan --init-config /etc/lemmarium/lemmascan.json

# Run with declarative config (add `--enable-devnet-faucet` on Devnet if desired)
lemmascan --config /etc/lemmarium/lemmascan.json
```

Put Caddy or Nginx in front of `127.0.0.1:8080` to terminate TLS (e.g. `https://api.devnet.lemmascan.org`; see `deploy/caddy/Caddyfile.example`).
A hardened systemd unit, JSON config template, and env file are provided in `deploy/systemd/lemmascan.service`, `deploy/systemd/lemmascan.json.example`, and `deploy/systemd/lemmascan.env.example`.

### Key Explorer API Endpoints (`/api/v1/*`)

| Endpoint | Purpose |
| :--- | :--- |
| `GET /api/v1/health` | Liveness, upstream reachability, and sync lag |
| `GET /api/v1/status` | Network, genesis pin, tip height, fee rates, summary counts, LRU stats, faucet flag |
| `GET /api/v1/blocks` · `/blocks/{height}` | Paginated blocks list and block detail with txs |
| `GET /api/v1/txs` · `/tx/{tx_cid}` | Filterable tx list and indexed + live tx detail |
| `GET /api/v1/goals` · `/goals/{goal_id}` | Bounty board (filter/sort/search) and goal statement + subgoals |
| `GET /api/v1/stubs` · `/stubs/{key}` | Active verified stubs, axioms, and `Stub.lean` interface |
| `GET /api/v1/source/{tx_cid}/{blob_index}` | Content-verified immutable Lean source via LRU cache |
| `GET /api/v1/roster` | Active validator and Archive DA roster with sealed sector counts, live online status, signed `software_version`, and `last_seen_unix_ms` |
| `GET /api/v1/peers` | Observed network peers from upstream `lmr_getPeers` (`node_id`, `role`, signed `software_version`, `connected`, `last_seen_unix_ms`) plus `version_counts` |
| `GET /api/v1/account/{wallet_id}` | Live account balance/seq/window + recent indexed txs |
| `GET /api/v1/search?q=...` | Unified instant search across heights, txs, goals, stubs, and nodes |
| `GET /api/v1/metrics/fees?limit=64` | Recent base-rate and tx-count series for charts |
| `POST /api/v1/faucet` | Devnet-only `0xF0` airdrop (strictly gated & per-IP/wallet rate-limited) |

## 3. Host the Decoupled `lemmascan-web` Static Frontend

The React + TypeScript frontend lives in its own standalone repository (`lemmascan-web`):

```bash
cd ../lemmascan-web
npm install
VITE_DEFAULT_API_HOST=https://api.devnet.lemmascan.org npm run build
```

Deploy `dist/` to Cloudflare Pages, GitHub Pages, Vercel, or any static CDN. Users can switch Explorer API hosts live in the top bar or link directly via `?api=https://api.devnet.lemmascan.org`.
