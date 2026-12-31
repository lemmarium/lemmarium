#!/usr/bin/env bash
set -euo pipefail

# Lemmarium M3 64-Node Real Linux Kernel Multi-Process Global WAN Stress Test (`v1.0.0-rc17`)
#
# Launches **64 independent OS `lemmarium-node` processes** inside **64 isolated Linux
# network namespaces** (`lmr64_n0..lmr64_n63`) across 4 continents (`16 CN / 16 US / 16 EU / 16 SA`),
# interconnected via 4 continental Linux bridges + `lmr64_router` with real kernel:
#   - `tc tbf rate 40mbit burst 1mbit` per node (40 Mbps home broadband)
#   - `tc netem` continental propagation delays (`30 / 200 / 500 / 1,000 ms` RTT) + realistic loss
#   - `ethtool -K ... gso off tso off gro off tx-udp-segmentation off` (real 1200-1500 B L2 UDP frames)
#   - Discovery mode separation (`DISCOVERY_MODE=preseeded|cold`, or `--discovery-mode <mode>`):
#       * `preseeded` (default): `K = 10` sparse Geo-RTT overlay (7 intra-continent + 3 cross-continent)
#         + 3-peer decentralized cross-region gossip bootstrap (full-directory propagation test).
#       * `cold`: sparse 3-seed initial dial & gossip bootstrap topology (2 intra-continent + 1 diverse
#         cross-continent seed per node, with `"preseed_directory": false` in `cluster.json`).
#   - Tuned per-process Tokio worker threads (`runtime.worker_threads = 2` via `node.json`) & WSL2 kernel limits (`inotify/neigh`)
#   - `W = 5` rotating BFT witnesses, 1 Byzantine equivocator (`n63`), medium-heavy `~1.54 MiB`
#     (`400` first-spend `ML-DSA-44` txs, `6 + 2` Cauchy RS-FEC) block at `h = 3`, live double fault
#     (`kill -9` on 2 nodes + hard EU continental partition) + ext4 SQLite/WAL recovery + heal!
#   - Strict `#31` & `#32` audit verification:
#       * Startup assertion on decentralized cross-region bootstrap in-degree distribution (no `n0` funnel!)
#       * Fail-fast pre-fault gate (no silent continuation if `< 58` at `h >= 2` or if cluster overshot `>= h5`)
#       * Checked exit codes on every `kill -9`, `ip link set down/up`, and restart + exact PID/generation/duration tracking
#       * Deep 64/64 SQLite (`state.sqlite`) verification across `h = 1..=target_h` (header hash, header bytes digest,
#         body hash, `h = 3` heavy tx count & payload digest) + fresh active-generation status & process liveness check
#       * Explicit coverage audit reporting any untriggered or out-of-scope condition without false claims.

BIN="${HOME}/lmr_wsl_target/release/lemmarium-node"
DISCOVERY_MODE="${DISCOVERY_MODE:-preseeded}"
BIN_SET=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --discovery-mode)
            if [[ $# -lt 2 ]]; then
                echo "ERROR: --discovery-mode requires an argument (preseeded|cold)" >&2
                exit 2
            fi
            DISCOVERY_MODE="$2"
            shift 2
            ;;
        --discovery-mode=*)
            DISCOVERY_MODE="${1#--discovery-mode=}"
            shift
            ;;
        -h|--help)
            cat << 'USAGE'
Usage: wsl_netns_64node_wan_stress.sh [BIN_PATH] [--discovery-mode preseeded|cold]

Environment overrides:
  DISCOVERY_MODE=preseeded|cold   Discovery topology mode (default: preseeded)
  TARGET_HEIGHT=5                 Target convergence height (default: 5)
  HEAVY_BLOCK_HEIGHT=3            Height of heavy ML-DSA-44 block (default: 3)
  HEAVY_BLOCK_TX_COUNT=400        Expected heavy block ledger_txs count (default: 400)
  PRE_FAULT_MIN_NODES=58          Minimum nodes at h>=2 before fault injection (default: 58)
  PRE_FAULT_TIMEOUT_SECS=90       Max seconds to reach pre-fault gate (default: 90)
  PARTITION_SECS=6                Hard EU partition duration in seconds (default: 6)
  CONVERGE_TIMEOUT_SECS=140       Max seconds for 64/64 convergence after heal (default: 140)
USAGE
            exit 0
            ;;
        -*)
            echo "ERROR: unknown option '$1'" >&2
            exit 2
            ;;
        *)
            if [[ "$BIN_SET" -eq 0 ]]; then
                BIN="$1"
                BIN_SET=1
                shift
            else
                echo "ERROR: unexpected extra positional argument '$1'" >&2
                exit 2
            fi
            ;;
    esac
done

case "$DISCOVERY_MODE" in
    preseeded|cold) ;;
    *)
        echo "ERROR: invalid DISCOVERY_MODE='$DISCOVERY_MODE' (expected 'preseeded' or 'cold')" >&2
        exit 2
        ;;
esac

N_NODES=64
TARGET_HEIGHT="${TARGET_HEIGHT:-5}"
HEAVY_BLOCK_HEIGHT="${HEAVY_BLOCK_HEIGHT:-3}"
HEAVY_BLOCK_TX_COUNT="${HEAVY_BLOCK_TX_COUNT:-400}"
PRE_FAULT_MIN_NODES="${PRE_FAULT_MIN_NODES:-58}"
PRE_FAULT_TIMEOUT_SECS="${PRE_FAULT_TIMEOUT_SECS:-90}"
PARTITION_SECS="${PARTITION_SECS:-6}"
CONVERGE_TIMEOUT_SECS="${CONVERGE_TIMEOUT_SECS:-140}"

WORK_DIR="/tmp/lmr64_netns_stress_$$"
declare -a PIDS=()
declare -a OLD_PIDS=()
declare -a GENERATIONS=()
declare -a LAUNCH_TS=()

cleanup() {
    set +e
    for pid in "${PIDS[@]:-}"; do
        if [[ -n "$pid" ]]; then
            kill -9 "$pid" 2>/dev/null || true
        fi
    done
    for pid in "${OLD_PIDS[@]:-}"; do
        if [[ -n "$pid" ]]; then
            kill -9 "$pid" 2>/dev/null || true
        fi
    done
    for ((i = 0; i < N_NODES; i++)); do
        ip netns pids "lmr64_n${i}" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
        ip netns del "lmr64_n${i}" 2>/dev/null || true
    done
    ip netns del "lmr64_router" 2>/dev/null || true
    for br in lmr64_br_cn lmr64_br_us lmr64_br_eu lmr64_br_sa; do
        ip link set "$br" down 2>/dev/null || true
        ip link del "$br" 2>/dev/null || true
    done
    rm -rf "$WORK_DIR"
}
trap cleanup EXIT

if [[ ! -x "$BIN" ]]; then
    echo "ERROR: binary not executable at $BIN" >&2
    exit 1
fi

# Detect optional binary CLI support for cold discovery without breaking older binaries.
BINARY_SUPPORTS_COLD_FLAG=0
if "$BIN" --help 2>&1 | grep -q -- '--cold-discovery'; then
    BINARY_SUPPORTS_COLD_FLAG=1
fi

echo "[NETNS-64] Configuration: mode=${DISCOVERY_MODE} binary_cold_flag=${BINARY_SUPPORTS_COLD_FLAG} target_h=${TARGET_HEIGHT} heavy_h=${HEAVY_BLOCK_HEIGHT} heavy_txs=${HEAVY_BLOCK_TX_COUNT} pre_fault_min=${PRE_FAULT_MIN_NODES}/${N_NODES} partition_secs=${PARTITION_SECS}"

# 1. Tune WSL2 kernel limits for 64+ independent QUIC OS processes & netns
sysctl -q -w fs.inotify.max_user_instances=8192 || true
sysctl -q -w net.ipv4.neigh.default.gc_thresh1=1024 || true
sysctl -q -w net.ipv4.neigh.default.gc_thresh2=4096 || true
sysctl -q -w net.ipv4.neigh.default.gc_thresh3=8192 || true
ulimit -n 65536 || true

# Clean any stale namespaces from an interrupted prior run
for ((i = 0; i < N_NODES; i++)); do
    ip netns del "lmr64_n${i}" 2>/dev/null || true
done
ip netns del "lmr64_router" 2>/dev/null || true
for br in lmr64_br_cn lmr64_br_us lmr64_br_eu lmr64_br_sa; do
    ip link del "$br" 2>/dev/null || true
done

mkdir -p "$WORK_DIR/data" "$WORK_DIR/status" "$WORK_DIR/logs"

echo "[NETNS-64] Creating 4 continental bridges + Linux router namespace (lmr64_router)..."
ip netns add lmr64_router
ip netns exec lmr64_router ip link set lo up
ip netns exec lmr64_router sysctl -q -w net.ipv4.ip_forward=1
ip netns exec lmr64_router sysctl -q -w net.ipv4.neigh.default.gc_thresh3=8192 || true

setup_continent() {
    local name="$1" subnet="$2" trunk_delay="$3" trunk_loss="$4"
    local br="lmr64_br_${name}"
    local v_br="v64_br_${name}"
    local v_rt="v64_rt_${name}"

    ip link add "$br" type bridge
    ip link set "$br" up
    ip link add "$v_br" type veth peer name "$v_rt"
    ip link set "$v_br" master "$br"
    ip link set "$v_br" up
    ip link set "$v_rt" netns lmr64_router
    ip netns exec lmr64_router ip addr add "10.64.${subnet}.1/24" dev "$v_rt"
    ip netns exec lmr64_router ip link set "$v_rt" up
    ethtool -K "$v_br" gso off tso off gro off tx-udp-segmentation off 2>/dev/null || true
    ip netns exec lmr64_router ethtool -K "$v_rt" gso off tso off gro off tx-udp-segmentation off 2>/dev/null || true

    # Apply realistic inter-continental trunk delay + loss on router egress
    ip netns exec lmr64_router tc qdisc add dev "$v_rt" root netem \
        delay "${trunk_delay}ms" loss "${trunk_loss}%" limit 8000
}

# Realistic pairwise RTT matrix:
#   Intra-continent:  ~30 ms (15ms per node link x 2)
#   CN <-> US:       ~200 ms (30 + 105 + 65)
#   CN <-> EU:       ~500 ms (30 + 105 + 365)
#   EU <-> SA:     ~1,000 ms (30 + 365 + 605)
setup_continent cn 1 105 0.6
setup_continent us 2 65  0.6
setup_continent eu 3 365 0.7
setup_continent sa 4 605 0.8

CONT_NAMES=(cn us eu sa)
CONT_SUBNETS=(1 2 3 4)

echo "[NETNS-64] Wiring 64 isolated Linux network namespaces (40 Mbps TBF + 15 ms access delay, GSO off)..."
for ((i = 0; i < N_NODES; i++)); do
    c=$((i % 4))
    local_id=$((i / 4))
    cname="${CONT_NAMES[$c]}"
    subnet="${CONT_SUBNETS[$c]}"
    host_ip=$((10 + local_id))
    ns="lmr64_n${i}"
    v_h="v64_h${i}"
    v_n="v64_n${i}"

    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
    ip link add "$v_h" type veth peer name "$v_n"
    ip link set "$v_h" master "lmr64_br_${cname}"
    ip link set "$v_h" up
    ip link set "$v_n" netns "$ns"
    ip netns exec "$ns" ip addr add "10.64.${subnet}.${host_ip}/24" dev "$v_n"
    ip netns exec "$ns" ip link set "$v_n" up
    ip netns exec "$ns" ip route add default via "10.64.${subnet}.1"

    ethtool -K "$v_h" gso off tso off gro off tx-udp-segmentation off 2>/dev/null || true
    ip netns exec "$ns" ethtool -K "$v_n" gso off tso off gro off tx-udp-segmentation off 2>/dev/null || true

    # Per-node 40 Mbps NIC shaper + 15 ms one-way access link (~30 ms intra-continent RTT)
    ip netns exec "$ns" tc qdisc add dev "$v_n" root handle 1: tbf rate 40mbit burst 1mbit limit 4mb
    ip netns exec "$ns" tc qdisc add dev "$v_n" parent 1:1 handle 10: netem delay 15ms limit 4000
done

echo "[NETNS-64] Verifying real Linux kernel continental RTTs via ICMP ping:"
printf "  CN(n0) <-> CN(n4) [intra ~30ms]:  "
ip netns exec lmr64_n0 ping -c 2 -W 2 10.64.1.11 | tail -n 1
printf "  CN(n0) <-> US(n1) [~200ms]:       "
ip netns exec lmr64_n0 ping -c 2 -W 3 10.64.2.10 | tail -n 1
printf "  CN(n0) <-> EU(n2) [~500ms]:       "
ip netns exec lmr64_n0 ping -c 2 -W 3 10.64.3.10 | tail -n 1
printf "  EU(n2) <-> SA(n3) [~1000ms]:      "
ip netns exec lmr64_n2 ping -c 2 -W 4 10.64.4.10 | tail -n 1

# 2. Generate 64-node cluster.json with genuinely decentralized cross-region bootstrap (`#32`)
#    and assert uniform bootstrap in-degree distribution before launching any process.
python3 - "$WORK_DIR/cluster.json" "$WORK_DIR/bootstrap_audit.json" \
    "$DISCOVERY_MODE" "$TARGET_HEIGHT" "$HEAVY_BLOCK_HEIGHT" "$HEAVY_BLOCK_TX_COUNT" << 'PY'
import collections
import json
import sys

cluster_out = sys.argv[1]
audit_out = sys.argv[2]
discovery_mode = sys.argv[3]
target_height = int(sys.argv[4])
heavy_block_height = int(sys.argv[5])
heavy_block_tx_count = int(sys.argv[6])

N = 64
REGIONS = 4
PER_REGION = N // REGIONS
subnets = [1, 2, 3, 4]
nodes = []

total_in_deg = collections.Counter({i: 0 for i in range(N)})
cross_in_deg = collections.Counter({i: 0 for i in range(N)})
region_pairs = collections.Counter()

for i in range(N):
    c = i % REGIONS
    loc = i // REGIONS  # 0..15 within continent
    ip = f"10.64.{subnets[c]}.{10 + loc}:19640"

    # Deterministic decentralized 3-peer bootstrap (`#32` fix — replaces buggy `(i * 7) % i == 0`):
    #   - 2 distinct intra-region peers using coprime offsets (-1 == +15, -5 == +11 mod 16)
    #   - 1 genuinely diverse cross-region peer via exact 64-node bijection across all 4x3 region pairs:
    #       boot_rc = (c + 1 + (loc % 3)) % 4   (spans all 3 remote regions from every region)
    #       remote_loc = (loc * 5 + 1) % 16     (coprime bijection on 0..15 -> exact cross in-degree == 1!)
    boot_intra1 = ((loc + 15) % PER_REGION) * REGIONS + c
    boot_intra2 = ((loc + 11) % PER_REGION) * REGIONS + c
    boot_rc = (c + 1 + (loc % (REGIONS - 1))) % REGIONS
    boot_cross = ((loc * 5 + 1) % PER_REGION) * REGIONS + boot_rc
    boot = sorted([boot_intra1, boot_intra2, boot_cross])

    assert len(set(boot)) == 3, f"n{i}: expected 3 distinct bootstrap peers, got {boot}"
    assert i not in boot, f"n{i}: self included in bootstrap {boot}"
    intra_cnt = sum(1 for p in boot if (p % REGIONS) == c)
    cross_cnt = sum(1 for p in boot if (p % REGIONS) != c)
    assert intra_cnt == 2 and cross_cnt == 1, (
        f"n{i}: expected 2 intra + 1 cross bootstrap peers, got intra={intra_cnt} cross={cross_cnt} ({boot})"
    )

    for p in boot:
        total_in_deg[p] += 1
        if (p % REGIONS) != c:
            cross_in_deg[p] += 1
            region_pairs[(c, p % REGIONS)] += 1

    if discovery_mode == "cold":
        # Cold sparse-seed mode: initial wire dial edges are restricted strictly to the 3 bootstrap seeds.
        peers = list(boot)
    else:
        # Pre-seeded full-directory propagation mode: K = 10 sparse Geo-RTT overlay
        # (7 intra-continent + 3 cross-continent bridges, 1 per remote continent, containing `boot`).
        peer_set = set()
        for step in (1, 2, 3, 5, 8, 11, 15):
            nb = ((loc + step) % PER_REGION) * REGIONS + c
            if nb != i:
                peer_set.add(nb)
        for rc in range(REGIONS):
            if rc != c:
                if rc == boot_rc:
                    nb = boot_cross
                else:
                    nb = ((loc * 3 + rc * 5) % PER_REGION) * REGIONS + rc
                peer_set.add(nb)
        peers = sorted(peer_set)

    nodes.append({
        "idx": i,
        "addr": ip,
        "is_archive": i < 8,
        "byzantine": "equivocate" if i == N - 1 else "",
        "peers": peers,
        "gossip_bootstrap": boot,
    })

# Startup assertion (`#32`): enforce uniform bootstrap in-degree & zero single-node funneling!
min_in = min(total_in_deg.values())
max_in = max(total_in_deg.values())
min_cross_in = min(cross_in_deg.values())
max_cross_in = max(cross_in_deg.values())
n0_cross_in = cross_in_deg[0]
expected_pairs = [(sc, dc) for sc in range(REGIONS) for dc in range(REGIONS) if sc != dc]
missing_pairs = [pair for pair in expected_pairs if region_pairs[pair] == 0]
min_pair_links = min(region_pairs[pair] for pair in expected_pairs)

assert min_in == 3 and max_in == 3, (
    f"BOOTSTRAP IN-DEGREE ASSERTION FAILED: min={min_in} max={max_in} (expected uniform 3/3)"
)
assert min_cross_in == 1 and max_cross_in == 1 and n0_cross_in == 1, (
    f"CROSS-REGION BOOTSTRAP FUNNEL DETECTED: min={min_cross_in} max={max_cross_in} n0={n0_cross_in}"
)
assert not missing_pairs and min_pair_links >= 5, (
    f"CROSS-REGION COVERAGE ASSERTION FAILED: missing={missing_pairs} min_pair_links={min_pair_links}"
)

cfg = {
    "discovery_mode": discovery_mode,
    "preseed_directory": discovery_mode == "preseeded",
    "witness_count": 5,
    "target_height": target_height,
    "round_timeout_ms": 14000,
    "block_interval_ms": 1200,
    "heavy_block_height": heavy_block_height,
    "heavy_block_tx_count": heavy_block_tx_count,
    "nodes": nodes,
}
with open(cluster_out, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)

audit = {
    "discovery_mode": discovery_mode,
    "preseed_directory_requested": discovery_mode == "preseeded",
    "wire_peer_degree": len(nodes[0]["peers"]),
    "bootstrap_out_degree": 3,
    "total_in_deg_min": min_in,
    "total_in_deg_max": max_in,
    "cross_region_in_deg_min": min_cross_in,
    "cross_region_in_deg_max": max_cross_in,
    "n0_cross_region_in_deg": n0_cross_in,
    "directed_region_pairs_covered": len(expected_pairs) - len(missing_pairs),
    "directed_region_pairs_total": len(expected_pairs),
    "min_links_per_region_pair": min_pair_links,
}
with open(audit_out, "w", encoding="utf-8") as f:
    json.dump(audit, f, indent=2)

print(
    f"[BOOTSTRAP-AUDIT] PASSED | mode={discovery_mode} wire_K={audit['wire_peer_degree']} "
    f"boot_out=3 | total_in_deg={min_in}..{max_in} | cross_region_in_deg={min_cross_in}..{max_cross_in} "
    f"(n0_cross_in={n0_cross_in}) | region_pairs={audit['directed_region_pairs_covered']}/"
    f"{audit['directed_region_pairs_total']} (min={min_pair_links}/pair)"
)
PY

echo "[NETNS-64] Pre-generating shared ~1.54 MiB (${HEAVY_BLOCK_TX_COUNT} ML-DSA-44 txs) BlockBody CBOR once..."
"$BIN" --cluster "$WORK_DIR/cluster.json" --gen-heavy-body "$WORK_DIR/heavy_body.cbor"

now_epoch_sec() {
    python3 -c 'import time; print(f"{time.time():.6f}")'
}

launch_node() {
    local idx="$1"
    local max_run_secs="${2:-300}"
    local gen="${3:-1}"
    local log_suffix="${4:-}"
    local -a extra_args=()

    if [[ "$DISCOVERY_MODE" == "cold" && "$BINARY_SUPPORTS_COLD_FLAG" -eq 1 ]]; then
        extra_args+=(--cold-discovery)
    fi

    local cfg_file="$WORK_DIR/node_cfg_${idx}_g${gen}.json"
    cat > "$cfg_file" <<EOF
{
  "runtime": {
    "worker_threads": 2,
    "max_run_secs": ${max_run_secs}
  }
}
EOF

    LAUNCH_TS[$idx]="$(now_epoch_sec)"
    GENERATIONS[$idx]="$gen"
    ip netns exec "lmr64_n${idx}" "$BIN" \
        --config "$cfg_file" \
        --index "$idx" \
        --cluster "$WORK_DIR/cluster.json" \
        --data-dir "$WORK_DIR/data/n${idx}" \
        --status-out "$WORK_DIR/status/n${idx}.json" \
        --heavy-body-file "$WORK_DIR/heavy_body.cbor" \
        "${extra_args[@]}" > "$WORK_DIR/logs/n${idx}${log_suffix}.log" 2>&1 &
    PIDS[$idx]="$!"
}

echo "[NETNS-64] Launching 64 independent OS lemmarium-node processes (mode=${DISCOVERY_MODE}, worker_threads=2, n63=Byzantine)..."
START_TS=$(date +%s)
for ((i = 0; i < N_NODES; i++)); do
    OLD_PIDS[$i]=""
    launch_node "$i" 300 1 ""
done

# Immediate startup liveness check (fail fast if any node crashed at boot)
sleep 0.5
DEAD_AT_BOOT=()
for ((i = 0; i < N_NODES; i++)); do
    if ! kill -0 "${PIDS[$i]}" 2>/dev/null; then
        DEAD_AT_BOOT+=("n${i}(pid=${PIDS[$i]})")
    fi
done
if [[ "${#DEAD_AT_BOOT[@]}" -gt 0 ]]; then
    echo "ERROR [PRECONDITION FAILED]: ${#DEAD_AT_BOOT[@]} node(s) exited immediately on startup: ${DEAD_AT_BOOT[*]}" >&2
    exit 1
fi

sample_cluster_resources() {
    local label="$1"
    python3 - "$label" "${PIDS[@]}" << 'PY'
import os, sys
label = sys.argv[1]
pids = sys.argv[2:]
rss_kb = pss_kb = thr = alive = 0
max_rss = 0
for p in pids:
    st = f"/proc/{p}/status"
    if not os.path.exists(st):
        continue
    alive += 1
    with open(st) as f:
        for line in f:
            if line.startswith("VmRSS:"):
                v = int(line.split()[1])
                rss_kb += v
                if v > max_rss:
                    max_rss = v
            elif line.startswith("Threads:"):
                thr += int(line.split()[1])
    sr = f"/proc/{p}/smaps_rollup"
    if os.path.exists(sr):
        with open(sr) as f:
            for line in f:
                if line.startswith("Pss:"):
                    pss_kb += int(line.split()[1])
                    break
print(
    f"[RES-{label}] alive={alive}/64 | total_PSS={pss_kb/1024:.1f} MiB "
    f"({pss_kb/max(alive,1)/1024:.1f} MiB/proc) | total_RSS={rss_kb/1024:.1f} MiB | "
    f"max_RSS={max_rss/1024:.1f} MiB | total_threads={thr} ({thr/max(alive,1):.1f}/proc)"
)
PY
}

# Fast single-process cluster status & liveness probe: prints
#   "alive ge2 ge_heavy ge_target min_h max_h dead_list"
probe_cluster_status() {
    python3 - "$WORK_DIR/status" "$N_NODES" "$HEAVY_BLOCK_HEIGHT" "$TARGET_HEIGHT" \
        "${PIDS[@]}" -- "${LAUNCH_TS[@]}" << 'PY'
import json, os, sys

status_dir = sys.argv[1]
n = int(sys.argv[2])
heavy_h = int(sys.argv[3])
target_h = int(sys.argv[4])
rest = sys.argv[5:]
sep = rest.index("--")
pids = rest[:sep]
launch_ts = [float(x) for x in rest[sep + 1:]]

alive = 0
ge2 = 0
ge_heavy = 0
ge_target = 0
min_h = 10**9
max_h = 0
dead = []

for i in range(n):
    pid = pids[i]
    proc_alive = False
    stat_path = f"/proc/{pid}/stat"
    if os.path.exists(stat_path):
        try:
            with open(stat_path) as f:
                fields = f.read().rsplit(")", 1)[1].split()
            if fields and fields[0] != "Z":
                proc_alive = True
        except OSError:
            proc_alive = False
    if proc_alive:
        alive += 1
    else:
        dead.append(f"n{i}(pid={pid})")

    h = 0
    st_path = os.path.join(status_dir, f"n{i}.json")
    if os.path.exists(st_path):
        try:
            st = os.stat(st_path)
            if st.st_mtime >= launch_ts[i]:
                with open(st_path) as f:
                    d = json.load(f)
                h = int(d.get("latest_height", 0))
        except (OSError, ValueError, TypeError):
            h = 0

    if h >= 2:
        ge2 += 1
    if h >= heavy_h:
        ge_heavy += 1
    if h >= target_h:
        ge_target += 1
    if h < min_h:
        min_h = h
    if h > max_h:
        max_h = h

if min_h == 10**9:
    min_h = 0

print(f"{alive} {ge2} {ge_heavy} {ge_target} {min_h} {max_h} {','.join(dead[:8]) if dead else 'none'}")
PY
}

# 3. Strict Pre-Fault Gate (`#31`): wait until >= PRE_FAULT_MIN_NODES reach h >= 2 AND max_h < TARGET_HEIGHT.
#    NEVER continue silently if the gate times out, processes die early, or the cluster overshoots past h5!
echo "[NETNS-64] Waiting for >= ${PRE_FAULT_MIN_NODES}/${N_NODES} nodes to reach h >= 2 (fault window strictly < h${TARGET_HEIGHT})..."
PRE_FAULT_GATE_OK=0
PRE_ALIVE=0; PRE_GE2=0; PRE_GE_HEAVY=0; PRE_GE_TARGET=0; PRE_MIN_H=0; PRE_MAX_H=0; PRE_DEAD="none"
MAX_PRE_TICKS=$((PRE_FAULT_TIMEOUT_SECS * 2))

for ((tick = 1; tick <= MAX_PRE_TICKS; tick++)); do
    read -r PRE_ALIVE PRE_GE2 PRE_GE_HEAVY PRE_GE_TARGET PRE_MIN_H PRE_MAX_H PRE_DEAD <<< "$(probe_cluster_status)"

    if [[ "$PRE_ALIVE" -lt "$N_NODES" ]]; then
        echo "ERROR [PRECONDITION FAILED]: premature process exit before fault window (alive=${PRE_ALIVE}/${N_NODES}, dead=${PRE_DEAD}, ge2=${PRE_GE2}, max_h=${PRE_MAX_H})" >&2
        exit 1
    fi

    if [[ "$PRE_MAX_H" -ge "$TARGET_HEIGHT" ]]; then
        echo "ERROR [FAULT WINDOW MISSED]: cluster overshot to max_h=${PRE_MAX_H} >= target_height=${TARGET_HEIGHT} (${PRE_GE_TARGET}/${N_NODES} at target, ${PRE_GE2}/${N_NODES} at h>=2) before fault injection! Re-run or increase block_interval_ms." >&2
        exit 1
    fi

    if [[ "$PRE_GE2" -ge "$PRE_FAULT_MIN_NODES" ]]; then
        PRE_FAULT_GATE_OK=1
        break
    fi

    sleep 0.5
done

if [[ "$PRE_FAULT_GATE_OK" -ne 1 ]]; then
    echo "ERROR [PRECONDITION FAILED]: pre-fault gate timed out after ${PRE_FAULT_TIMEOUT_SECS}s with only ${PRE_GE2}/${N_NODES} nodes at h>=2 (required >= ${PRE_FAULT_MIN_NODES}; min_h=${PRE_MIN_H}, max_h=${PRE_MAX_H}, alive=${PRE_ALIVE}/${N_NODES})" >&2
    exit 1
fi

# Verify persisted SQLite heights and live processes right at the pre-fault boundary (`#31`).
python3 - "$WORK_DIR/data" "$WORK_DIR/pre_fault_audit.json" \
    "$N_NODES" "$PRE_FAULT_MIN_NODES" "$HEAVY_BLOCK_HEIGHT" "$TARGET_HEIGHT" "${PIDS[@]}" << 'PY'
import json, os, sqlite3, sys

data_dir = sys.argv[1]
out_path = sys.argv[2]
n = int(sys.argv[3])
min_nodes = int(sys.argv[4])
heavy_h = int(sys.argv[5])
target_h = int(sys.argv[6])
pids = sys.argv[7:]

db_heights = []
alive = 0
dead = []
for i in range(n):
    pid = pids[i]
    ok = False
    st_path = f"/proc/{pid}/stat"
    if os.path.exists(st_path):
        try:
            with open(st_path) as f:
                fields = f.read().rsplit(")", 1)[1].split()
            ok = bool(fields) and fields[0] != "Z"
        except OSError:
            ok = False
    if ok:
        alive += 1
    else:
        dead.append(f"n{i}(pid={pid})")

    db_path = os.path.join(data_dir, f"n{i}", "state.sqlite")
    h = 0
    if os.path.exists(db_path):
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5.0)
        try:
            row = conn.execute("SELECT COALESCE(MAX(height), 0) FROM blocks").fetchone()
            h = int(row[0]) if row and row[0] is not None else 0
        finally:
            conn.close()
    db_heights.append(h)

db_ge2 = sum(1 for h in db_heights if h >= 2)
db_ge_heavy = sum(1 for h in db_heights if h >= heavy_h)
db_min_h = min(db_heights)
db_max_h = max(db_heights)
eu_max_h = max(db_heights[i] for i in range(n) if (i % 4) == 2)

audit = {
    "alive": alive,
    "db_ge2": db_ge2,
    "db_ge_heavy": db_ge_heavy,
    "db_min_h": db_min_h,
    "db_max_h": db_max_h,
    "n1_db_h": db_heights[1],
    "n5_db_h": db_heights[5],
    "eu_db_max_h": eu_max_h,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(audit, f, indent=2)

if alive != n:
    print(f"ERROR [PRECONDITION FAILED]: pre-fault boundary liveness {alive}/{n} (dead={dead[:8]})", file=sys.stderr)
    sys.exit(1)
if db_max_h >= target_h:
    print(
        f"ERROR [FAULT WINDOW MISSED]: SQLite persisted max_h={db_max_h} >= target_height={target_h} "
        f"(db_ge2={db_ge2}/{n}) right before fault injection!",
        file=sys.stderr,
    )
    sys.exit(1)
if db_ge2 < min_nodes:
    print(
        f"ERROR [PRECONDITION FAILED]: SQLite persisted heights at h>=2 only {db_ge2}/{n} < {min_nodes} "
        f"(min_h={db_min_h}, max_h={db_max_h})",
        file=sys.stderr,
    )
    sys.exit(1)

print(
    f"[PRE-FAULT-GATE] PASSED | alive={alive}/{n} | sqlite_ge2={db_ge2}/{n} "
    f"sqlite_min_h={db_min_h} sqlite_max_h={db_max_h} (< h{target_h}) | "
    f"n1_h={db_heights[1]} n5_h={db_heights[5]} eu_max_h={eu_max_h} ge_h{heavy_h}={db_ge_heavy}/{n}"
)
PY

elapsed=$(($(date +%s) - START_TS))
echo "[NETNS-64] Pre-fault progress confirmed at elapsed=${elapsed}s"
sample_cluster_resources "PRE_FAULT"

# 4. Inject LIVE DOUBLE FAULT with checked exit codes, PID/generation tracking, and measured partition duration (`#31`):
#    kill -9 n1 (US) & n5 (US) + HARD EU CONTINENTAL PARTITION (16 EU nodes isolated!)
echo "[FAULT-64] Injecting DOUBLE FAULT: kill -9 n1 (pid=${PIDS[1]}) & n5 (pid=${PIDS[5]}) + HARD EU CONTINENTAL PARTITION (v64_rt_eu DOWN)..."

OLD_PIDS[1]="${PIDS[1]}"
OLD_PIDS[5]="${PIDS[5]}"

if ! kill -0 "${OLD_PIDS[1]}" 2>/dev/null; then
    echo "ERROR [FAULT INJECTION FAILED]: n1 (pid=${OLD_PIDS[1]}) was not alive prior to kill -9" >&2
    exit 1
fi
if ! kill -0 "${OLD_PIDS[5]}" 2>/dev/null; then
    echo "ERROR [FAULT INJECTION FAILED]: n5 (pid=${OLD_PIDS[5]}) was not alive prior to kill -9" >&2
    exit 1
fi

set +e
kill -9 "${OLD_PIDS[1]}"
KILL1_RC=$?
kill -9 "${OLD_PIDS[5]}"
KILL5_RC=$?
set -e

if [[ "$KILL1_RC" -ne 0 ]]; then
    echo "ERROR [FAULT INJECTION FAILED]: kill -9 n1 (pid=${OLD_PIDS[1]}) failed with rc=${KILL1_RC}" >&2
    exit 1
fi
if [[ "$KILL5_RC" -ne 0 ]]; then
    echo "ERROR [FAULT INJECTION FAILED]: kill -9 n5 (pid=${OLD_PIDS[5]}) failed with rc=${KILL5_RC}" >&2
    exit 1
fi

# Reap killed children and confirm zero lingering processes in lmr64_n1 / lmr64_n5 (ensures DataDirLock release)
set +e
wait "${OLD_PIDS[1]}" 2>/dev/null
KILL1_WAIT_RC=$?
wait "${OLD_PIDS[5]}" 2>/dev/null
KILL5_WAIT_RC=$?
set -e

if kill -0 "${OLD_PIDS[1]}" 2>/dev/null || kill -0 "${OLD_PIDS[5]}" 2>/dev/null; then
    echo "ERROR [FAULT INJECTION FAILED]: killed processes still alive after kill -9 (n1=${OLD_PIDS[1]}, n5=${OLD_PIDS[5]})" >&2
    exit 1
fi

# Remove stale generation-1 status files for killed nodes so generation-2 must emit fresh status files!
rm -f "$WORK_DIR/status/n1.json" "$WORK_DIR/status/n5.json"

PART_START_NS=$(date +%s%N)
set +e
ip netns exec lmr64_router ip link set v64_rt_eu down
EU_DOWN_RC=$?
set -e
if [[ "$EU_DOWN_RC" -ne 0 ]]; then
    echo "ERROR [FAULT INJECTION FAILED]: ip link set v64_rt_eu down failed with rc=${EU_DOWN_RC}" >&2
    exit 1
fi

EU_LINK_STATE_DOWN="$(ip netns exec lmr64_router ip -o link show v64_rt_eu)"
if [[ "$EU_LINK_STATE_DOWN" == *",UP"* || "$EU_LINK_STATE_DOWN" == *"<UP,"* ]]; then
    echo "ERROR [FAULT INJECTION FAILED]: v64_rt_eu remained UP after link down: $EU_LINK_STATE_DOWN" >&2
    exit 1
fi

echo "[FAULT-64] Verified fault active: kill_n1_rc=${KILL1_RC}(wait=${KILL1_WAIT_RC}) kill_n5_rc=${KILL5_RC}(wait=${KILL5_WAIT_RC}) eu_down_rc=${EU_DOWN_RC} (sleeping ${PARTITION_SECS}s)"
sleep "$PARTITION_SECS"

# Verify partition remained DOWN throughout window and snapshot pre-heal EU vs non-EU max height
EU_LINK_STATE_PRE_HEAL="$(ip netns exec lmr64_router ip -o link show v64_rt_eu)"
if [[ "$EU_LINK_STATE_PRE_HEAL" == *",UP"* || "$EU_LINK_STATE_PRE_HEAL" == *"<UP,"* ]]; then
    echo "ERROR [FAULT INJECTION FAILED]: v64_rt_eu unexpectedly came back UP before heal: $EU_LINK_STATE_PRE_HEAL" >&2
    exit 1
fi

read -r EU_PRE_HEAL_MAX_H NON_EU_PRE_HEAL_MAX_H <<< "$(python3 - "$WORK_DIR/status" "$N_NODES" << 'PY'
import json, os, sys
sdir, n = sys.argv[1], int(sys.argv[2])
eu_max = non_eu_max = 0
for i in range(n):
    p = os.path.join(sdir, f"n{i}.json")
    h = 0
    if os.path.exists(p):
        try:
            with open(p) as f:
                h = int(json.load(f).get("latest_height", 0))
        except (OSError, ValueError):
            h = 0
    if (i % 4) == 2:
        eu_max = max(eu_max, h)
    else:
        non_eu_max = max(non_eu_max, h)
print(f"{eu_max} {non_eu_max}")
PY
)"

# 5. HEAL: Restore EU continental trunk & restart n1 & n5 as generation 2 from ext4 SQLite+WAL!
echo "[HEAL-64] Restoring EU continental trunk (v64_rt_eu UP) & restarting n1, n5 as generation 2..."
set +e
ip netns exec lmr64_router ip link set v64_rt_eu up
EU_UP_RC=$?
set -e
PART_END_NS=$(date +%s%N)
EU_PART_DURATION_MS=$(( (PART_END_NS - PART_START_NS) / 1000000 ))

if [[ "$EU_UP_RC" -ne 0 ]]; then
    echo "ERROR [HEAL FAILED]: ip link set v64_rt_eu up failed with rc=${EU_UP_RC}" >&2
    exit 1
fi

EU_LINK_STATE_UP="$(ip netns exec lmr64_router ip -o link show v64_rt_eu)"
if [[ "$EU_LINK_STATE_UP" != *",UP"* && "$EU_LINK_STATE_UP" != *"<UP,"* ]]; then
    echo "ERROR [HEAL FAILED]: v64_rt_eu did not return UP after heal: $EU_LINK_STATE_UP" >&2
    exit 1
fi

for r_idx in 1 5; do
    launch_node "$r_idx" 240 2 "_gen2"
    if [[ "${PIDS[$r_idx]}" == "${OLD_PIDS[$r_idx]}" ]]; then
        echo "ERROR [HEAL FAILED]: restarted n${r_idx} unexpectedly reused old pid ${OLD_PIDS[$r_idx]}" >&2
        exit 1
    fi
done

sleep 1
for r_idx in 1 5; do
    if ! kill -0 "${PIDS[$r_idx]}" 2>/dev/null; then
        echo "ERROR [HEAL FAILED]: restarted generation-2 n${r_idx} (pid=${PIDS[$r_idx]}) exited prematurely! Tail of log:" >&2
        tail -n 40 "$WORK_DIR/logs/n${r_idx}_gen2.log" >&2 || true
        exit 1
    fi
done

echo "[HEAL-64] Verified heal active: eu_up_rc=${EU_UP_RC} actual_partition_ms=${EU_PART_DURATION_MS} | n1: gen=2 old_pid=${OLD_PIDS[1]}->new_pid=${PIDS[1]} | n5: gen=2 old_pid=${OLD_PIDS[5]}->new_pid=${PIDS[5]} | pre_heal_max_h(eu=${EU_PRE_HEAL_MAX_H}, non_eu=${NON_EU_PRE_HEAL_MAX_H})"

echo "[NETNS-64] Waiting for all 64 OS processes across CN/US/EU/SA to converge to h=${TARGET_HEIGHT} (including ~1.54 MiB ML-DSA-44 h=${HEAVY_BLOCK_HEIGHT} RS-FEC)..."
CONVERGED=0
PEAK_SAMPLED=0
for ((tick = 1; tick <= CONVERGE_TIMEOUT_SECS; tick++)); do
    read -r cur_alive cur_ge2 cur_ge_heavy cur_ge_target cur_min_h cur_max_h cur_dead <<< "$(probe_cluster_status)"

    if [[ "$cur_alive" -lt "$N_NODES" ]]; then
        echo "ERROR [CONVERGENCE FAILED]: process(es) died during post-heal convergence (alive=${cur_alive}/${N_NODES}, dead=${cur_dead}, min_h=${cur_min_h}, max_h=${cur_max_h})" >&2
        exit 1
    fi

    if [[ "$cur_ge_heavy" -ge 48 && "$PEAK_SAMPLED" -eq 0 ]]; then
        sample_cluster_resources "POST_HEAVY_H${HEAVY_BLOCK_HEIGHT}"
        PEAK_SAMPLED=1
    fi

    if [[ $((tick % 5)) -eq 0 || "$cur_ge_target" -eq "$N_NODES" ]]; then
        el=$(($(date +%s) - START_TS))
        echo "  [t=${el}s] alive=${cur_alive}/${N_NODES} min_h=${cur_min_h} max_h=${cur_max_h} | >=h${HEAVY_BLOCK_HEIGHT}(1.54MiB): ${cur_ge_heavy}/${N_NODES} | >=h${TARGET_HEIGHT}: ${cur_ge_target}/${N_NODES}"
    fi

    if [[ "$cur_ge_target" -eq "$N_NODES" ]]; then
        CONVERGED=1
        break
    fi
    sleep 1
done

sample_cluster_resources "FINAL_H${TARGET_HEIGHT}"

# Write structured manifest for final deep verification across all 64 processes, status files, and SQLite DBs.
ELAPSED_TOTAL=$(($(date +%s) - START_TS))
python3 - "$WORK_DIR/audit_manifest.json" \
    "$WORK_DIR" "$N_NODES" "$TARGET_HEIGHT" "$HEAVY_BLOCK_HEIGHT" "$HEAVY_BLOCK_TX_COUNT" \
    "$DISCOVERY_MODE" "$BINARY_SUPPORTS_COLD_FLAG" "$CONVERGED" "$ELAPSED_TOTAL" \
    "$KILL1_RC" "$KILL1_WAIT_RC" "$KILL5_RC" "$KILL5_WAIT_RC" \
    "$EU_DOWN_RC" "$EU_UP_RC" "$EU_PART_DURATION_MS" "$PARTITION_SECS" \
    "$EU_PRE_HEAL_MAX_H" "$NON_EU_PRE_HEAL_MAX_H" \
    "${PIDS[@]}" -- "${OLD_PIDS[@]}" -- "${GENERATIONS[@]}" -- "${LAUNCH_TS[@]}" << 'PY'
import json, os, sys

out_path = sys.argv[1]
work_dir = sys.argv[2]
n_nodes = int(sys.argv[3])
target_height = int(sys.argv[4])
heavy_h = int(sys.argv[5])
heavy_txs = int(sys.argv[6])
discovery_mode = sys.argv[7]
binary_cold_flag = bool(int(sys.argv[8]))
converged = bool(int(sys.argv[9]))
elapsed_secs = int(sys.argv[10])
kill1_rc = int(sys.argv[11])
kill1_wait_rc = int(sys.argv[12])
kill5_rc = int(sys.argv[13])
kill5_wait_rc = int(sys.argv[14])
eu_down_rc = int(sys.argv[15])
eu_up_rc = int(sys.argv[16])
eu_part_ms = int(sys.argv[17])
partition_secs = int(sys.argv[18])
eu_pre_heal_max_h = int(sys.argv[19])
non_eu_pre_heal_max_h = int(sys.argv[20])

rest = sys.argv[21:]
s1 = rest.index("--")
pids = [int(x) for x in rest[:s1]]
rest = rest[s1 + 1:]
s2 = rest.index("--")
old_pids = [int(x) if x else None for x in rest[:s2]]
rest = rest[s2 + 1:]
s3 = rest.index("--")
gens = [int(x) for x in rest[:s3]]
launch_ts = [float(x) for x in rest[s3 + 1:]]

cont_names = ["cn", "us", "eu", "sa"]
with open(os.path.join(work_dir, "bootstrap_audit.json"), encoding="utf-8") as f:
    bootstrap_audit = json.load(f)
with open(os.path.join(work_dir, "pre_fault_audit.json"), encoding="utf-8") as f:
    pre_fault_audit = json.load(f)

manifest = {
    "work_dir": work_dir,
    "n_nodes": n_nodes,
    "target_height": target_height,
    "heavy_block_height": heavy_h,
    "expected_heavy_tx_count": heavy_txs,
    "discovery_mode": discovery_mode,
    "binary_supports_cold_flag": binary_cold_flag,
    "converged": converged,
    "elapsed_secs": elapsed_secs,
    "bootstrap_audit": bootstrap_audit,
    "pre_fault_audit": pre_fault_audit,
    "fault_audit": {
        "kill_n1_rc": kill1_rc,
        "kill_n1_wait_rc": kill1_wait_rc,
        "kill_n5_rc": kill5_rc,
        "kill_n5_wait_rc": kill5_wait_rc,
        "eu_down_rc": eu_down_rc,
        "eu_up_rc": eu_up_rc,
        "eu_partition_duration_ms": eu_part_ms,
        "eu_partition_target_secs": partition_secs,
        "eu_pre_heal_max_h": eu_pre_heal_max_h,
        "non_eu_pre_heal_max_h": non_eu_pre_heal_max_h,
    },
    "nodes": [
        {
            "idx": i,
            "continent": cont_names[i % 4],
            "pid": pids[i],
            "old_pid": old_pids[i],
            "generation": gens[i],
            "launch_ts": launch_ts[i],
        }
        for i in range(n_nodes)
    ],
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(manifest, f, indent=2)
PY

# 6. Strict 64/64 Deep Audit (`#31` + `#32`):
#    - Live process generation/PID + fresh status file verification (anti-stale-status guard)
#    - Full per-height (h = 1..=target_h) SQLite `blocks` header_hash, header_cbor digest,
#      body_cbor hash, active_chain_hash, and tip 4-JMT root cross-check across ALL 64 DBs
#    - Heavy block `h = 3` actual `BlockBody.ledger_txs` count + `tx_index` + payload size + body hash
#    - Explicit coverage & untriggered condition audit (zero misleading claims!)
python3 - "$WORK_DIR/audit_manifest.json" << 'PY'
import hashlib
import json
import os
import sqlite3
import struct
import sys
import time


# Minimal, self-contained strict RFC 8949 CBOR decoder (zero external packages needed).
def decode_cbor(data: bytes):
    mv = memoryview(data)
    n = len(mv)

    def read_uint(pos: int, ai: int):
        if ai < 24:
            return ai, pos
        if ai == 24:
            return mv[pos], pos + 1
        if ai == 25:
            return struct.unpack_from(">H", mv, pos)[0], pos + 2
        if ai == 26:
            return struct.unpack_from(">I", mv, pos)[0], pos + 4
        if ai == 27:
            return struct.unpack_from(">Q", mv, pos)[0], pos + 8
        raise ValueError(f"unsupported CBOR additional info {ai} at offset {pos}")

    def parse(pos: int):
        if pos >= n:
            raise ValueError("unexpected EOF in CBOR")
        b = mv[pos]
        pos += 1
        major = b >> 5
        ai = b & 0x1F
        if major == 0:
            return read_uint(pos, ai)
        if major == 1:
            val, pos = read_uint(pos, ai)
            return -1 - val, pos
        if major == 2:
            ln, pos = read_uint(pos, ai)
            end = pos + ln
            if end > n:
                raise ValueError("truncated CBOR bstr")
            return bytes(mv[pos:end]), end
        if major == 3:
            ln, pos = read_uint(pos, ai)
            end = pos + ln
            if end > n:
                raise ValueError("truncated CBOR tstr")
            return bytes(mv[pos:end]).decode("utf-8"), end
        if major == 4:
            ln, pos = read_uint(pos, ai)
            out = []
            for _ in range(ln):
                item, pos = parse(pos)
                out.append(item)
            return out, pos
        if major == 5:
            ln, pos = read_uint(pos, ai)
            out = {}
            for _ in range(ln):
                k, pos = parse(pos)
                v, pos = parse(pos)
                out[k] = v
            return out, pos
        if major == 6:
            _tag, pos = read_uint(pos, ai)
            return parse(pos)
        if major == 7:
            if ai == 20:
                return False, pos
            if ai == 21:
                return True, pos
            if ai in (22, 23):
                return None, pos
            raise ValueError(f"unsupported CBOR simple value {ai}")
        raise ValueError(f"unsupported CBOR major type {major}")

    val, end = parse(0)
    if end != n:
        raise ValueError(f"trailing CBOR bytes: consumed {end} of {n}")
    return val


def is_expected_node_proc_alive(pid: int, idx: int):
    stat_path = f"/proc/{pid}/stat"
    cmd_path = f"/proc/{pid}/cmdline"
    if not os.path.exists(stat_path):
        return False, "proc_missing"
    try:
        with open(stat_path, encoding="utf-8", errors="replace") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        if not fields or fields[0] == "Z":
            return False, f"proc_zombie(state={fields[0] if fields else '?'})"
        with open(cmd_path, "rb") as f:
            argv = [a.decode("utf-8", errors="replace") for a in f.read().split(b"\x00") if a]
        if not any("lemmarium-node" in a for a in argv):
            return False, f"unexpected_cmdline({argv[:3]})"
        idx_matched = False
        for k in range(len(argv) - 1):
            if argv[k] == "--index" and argv[k + 1] == str(idx):
                idx_matched = True
                break
        if not idx_matched:
            return False, f"index_mismatch_in_cmdline({argv[:8]})"
        return True, "ok"
    except OSError as exc:
        return False, f"proc_read_error({exc})"


with open(sys.argv[1], encoding="utf-8") as f:
    manifest = json.load(f)

work_dir = manifest["work_dir"]
status_dir = os.path.join(work_dir, "status")
data_dir = os.path.join(work_dir, "data")
n_nodes = manifest["n_nodes"]
target_h = manifest["target_height"]
heavy_h = manifest["heavy_block_height"]
expected_heavy_txs = manifest["expected_heavy_tx_count"]
discovery_mode = manifest["discovery_mode"]
binary_cold_flag = manifest["binary_supports_cold_flag"]
converged = manifest["converged"]
elapsed = manifest["elapsed_secs"]
boot_audit = manifest["bootstrap_audit"]
pre_fault = manifest["pre_fault_audit"]
fault_audit = manifest["fault_audit"]

audit_now = time.time()
bad = []
untriggered = []

roots_ref = None
total_shards = total_pulls = total_busy = total_fb74 = total_ds = total_lag = 0
peer_degs = []
dir_learned = []
heights = []
alive_ok_count = 0
fresh_status_count = 0

# Reference per-height SQLite digests across all 64 DBs: h -> (header_hash_hex, header_cbor_sha256, body_hash_hex, active_chain_hex)
per_height_ref = {}
decoded_headers = {}
decoded_heavy_bodies = {}
heavy_body_bytes_ref = None
heavy_body_tx_count_ref = None
heavy_tx_index_counts = []
sqlite_ok_count = 0

for node in manifest["nodes"]:
    i = node["idx"]
    pid = node["pid"]
    old_pid = node["old_pid"]
    gen = node["generation"]
    launch_ts = node["launch_ts"]

    # 1. Process liveness + generation/PID audit
    proc_ok, proc_reason = is_expected_node_proc_alive(pid, i)
    if proc_ok:
        alive_ok_count += 1
    else:
        bad.append(f"n{i}: process not alive/valid (pid={pid}, gen={gen}, reason={proc_reason})")

    if i in (1, 5):
        if gen != 2 or old_pid is None or pid == old_pid:
            bad.append(f"n{i}: expected restarted generation=2 with new pid (gen={gen}, old={old_pid}, new={pid})")
        elif os.path.exists(f"/proc/{old_pid}"):
            bad.append(f"n{i}: pre-crash pid={old_pid} still present in /proc")

    # 2. Fresh status file audit (must be written strictly by current generation & recently updated)
    st_path = os.path.join(status_dir, f"n{i}.json")
    status_roots = None
    if not os.path.exists(st_path):
        bad.append(f"n{i}: missing status file")
    else:
        mtime = os.stat(st_path).st_mtime
        age = audit_now - mtime
        if mtime < launch_ts:
            bad.append(
                f"n{i}: STALE status file from earlier generation (mtime={mtime:.3f} < launch_ts={launch_ts:.3f}, gen={gen})"
            )
        elif age > 10.0:
            bad.append(f"n{i}: stale status timestamp (age={age:.2f}s > 10.0s)")
        else:
            fresh_status_count += 1

        with open(st_path, encoding="utf-8") as sf:
            d = json.load(sf)

        h = int(d["latest_height"])
        heights.append(h)
        status_roots = d["state_roots_hex"]
        total_shards += int(d["shards_pushed_ok"])
        total_pulls += int(d["shard_pulls_sent"])
        total_busy += int(d["shard_pulls_busy"])
        total_fb74 += int(d["block_fallbacks_0x74"])
        total_ds += int(d["double_signs_detected"])
        total_lag += int(d["gossip_blk_lagged"]) + int(d["gossip_tx_lagged"])
        peer_degs.append(int(d["connected_peers"]))
        dir_learned.append(int(d.get("peer_dir_records_learned", 0)))

        if d.get("safety_halt_reason") is not None:
            bad.append(f"n{i}: safety_halt_reason={d['safety_halt_reason']!r}")
        if h != target_h:
            bad.append(f"n{i}: status height={h} != {target_h}")
        if roots_ref is None:
            roots_ref = status_roots
        elif status_roots != roots_ref:
            bad.append(f"n{i}: status 4-JMT root mismatch {status_roots[0][:12]} != {roots_ref[0][:12]}")

    # 3. Full per-height SQLite DB audit (`state.sqlite`)
    db_path = os.path.join(data_dir, f"n{i}", "state.sqlite")
    if not os.path.exists(db_path):
        bad.append(f"n{i}: missing SQLite DB at {db_path}")
        continue

    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=10.0)
    try:
        qc = conn.execute("PRAGMA quick_check").fetchone()
        if not qc or qc[0] != "ok":
            bad.append(f"n{i}: SQLite quick_check failed: {qc}")

        rows = conn.execute(
            "SELECT height, header_hash, header_cbor, body_cbor, has_body, active_chain_hash "
            "FROM blocks WHERE height >= 1 ORDER BY height ASC"
        ).fetchall()

        got_heights = [int(r[0]) for r in rows]
        expected_heights = list(range(1, target_h + 1))
        if got_heights != expected_heights:
            bad.append(f"n{i}: SQLite block heights={got_heights} != {expected_heights}")
            continue

        node_db_ok = True
        for row_h, hh_blob, hdr_cbor, body_cbor, has_body, actx_blob in rows:
            hh_hex = bytes(hh_blob).hex()
            hdr_bytes = bytes(hdr_cbor)
            body_bytes = bytes(body_cbor)
            actx_hex = bytes(actx_blob).hex()

            hdr_sha = hashlib.sha256(hdr_bytes).hexdigest()
            body_sha = hashlib.sha256(body_bytes).hexdigest()

            if int(has_body) != 1:
                bad.append(f"n{i}: h={row_h} has_body={has_body} != 1")
                node_db_ok = False
            if hh_hex != hdr_sha:
                bad.append(f"n{i}: h={row_h} header_hash {hh_hex[:12]} != sha256(header_cbor) {hdr_sha[:12]}")
                node_db_ok = False

            # Decode each distinct header_cbor once and verify internal invariants
            if hdr_sha not in decoded_headers:
                hdr_obj = decode_cbor(hdr_bytes)
                if not isinstance(hdr_obj, list) or len(hdr_obj) != 16:
                    bad.append(f"n{i}: h={row_h} malformed BlockHeader CBOR (len={len(hdr_obj) if isinstance(hdr_obj, list) else 'non-list'})")
                    node_db_ok = False
                    decoded_headers[hdr_sha] = None
                else:
                    decoded_headers[hdr_sha] = hdr_obj

            hdr_obj = decoded_headers[hdr_sha]
            if hdr_obj is not None:
                if int(hdr_obj[1]) != row_h:
                    bad.append(f"n{i}: h={row_h} header.block_height={hdr_obj[1]} mismatch")
                    node_db_ok = False
                hdr_body_hash = bytes(hdr_obj[6]).hex()
                if hdr_body_hash != body_sha:
                    bad.append(
                        f"n{i}: h={row_h} header.body_hash {hdr_body_hash[:12]} != sha256(body_cbor) {body_sha[:12]}"
                    )
                    node_db_ok = False
                if row_h == target_h and status_roots is not None:
                    db_tip_roots = [bytes(hdr_obj[idx]).hex() for idx in (8, 9, 10, 11)]
                    if db_tip_roots != status_roots:
                        bad.append(
                            f"n{i}: tip h={target_h} SQLite header roots {db_tip_roots[0][:12]} != status roots {status_roots[0][:12]}"
                        )
                        node_db_ok = False

            sig_tuple = (hh_hex, hdr_sha, body_sha, actx_hex)
            if row_h not in per_height_ref:
                per_height_ref[row_h] = sig_tuple
            elif per_height_ref[row_h] != sig_tuple:
                ref_hh, ref_hs, ref_bs, ref_ac = per_height_ref[row_h]
                bad.append(
                    f"n{i}: h={row_h} SQLite consensus divergence "
                    f"(hh={hh_hex[:10]}/{ref_hh[:10]} hdr={hdr_sha[:10]}/{ref_hs[:10]} "
                    f"body={body_sha[:10]}/{ref_bs[:10]} ctx={actx_hex[:10]}/{ref_ac[:10]})"
                )
                node_db_ok = False

            # 4. Heavy block (`h = 3`) payload + ledger_txs count verification
            if row_h == heavy_h:
                if body_sha not in decoded_heavy_bodies:
                    body_obj = decode_cbor(body_bytes)
                    if not isinstance(body_obj, list) or len(body_obj) != 9:
                        bad.append(f"n{i}: h={heavy_h} malformed BlockBody CBOR")
                        node_db_ok = False
                        decoded_heavy_bodies[body_sha] = (-1, len(body_bytes))
                    else:
                        ledger_tx_count = len(body_obj[3])
                        decoded_heavy_bodies[body_sha] = (ledger_tx_count, len(body_bytes))

                tx_cnt, b_len = decoded_heavy_bodies[body_sha]
                heavy_body_bytes_ref = b_len if heavy_body_bytes_ref is None else heavy_body_bytes_ref
                heavy_body_tx_count_ref = tx_cnt if heavy_body_tx_count_ref is None else heavy_body_tx_count_ref
                if tx_cnt != expected_heavy_txs:
                    bad.append(
                        f"n{i}: h={heavy_h} BlockBody.ledger_txs count={tx_cnt} != expected {expected_heavy_txs}"
                    )
                    node_db_ok = False
                if b_len < 1_000_000:
                    bad.append(
                        f"n{i}: h={heavy_h} BlockBody size={b_len} B < 1,000,000 B (heavy block not injected!)"
                    )
                    node_db_ok = False

        # Cross-verify SQLite `tx_index` at heavy_h for `0xF0` (240) DevnetAirdrop txs
        tx_idx_row = conn.execute(
            "SELECT COUNT(*) FROM tx_index WHERE included_height = ? AND tx_kind = 240",
            (heavy_h,),
        ).fetchone()
        tx_idx_cnt = int(tx_idx_row[0]) if tx_idx_row else 0
        heavy_tx_index_counts.append(tx_idx_cnt)
        if tx_idx_cnt != expected_heavy_txs:
            bad.append(
                f"n{i}: SQLite tx_index(h={heavy_h}, kind=0xF0) count={tx_idx_cnt} != expected {expected_heavy_txs}"
            )
            node_db_ok = False

        if node_db_ok:
            sqlite_ok_count += 1
    finally:
        conn.close()

# 5. Fault & Coverage Audit (report every untriggered / non-covered condition explicitly!)
if fault_audit["eu_partition_duration_ms"] < max(1000, (fault_audit["eu_partition_target_secs"] - 1) * 1000):
    bad.append(
        f"EU partition duration too short: {fault_audit['eu_partition_duration_ms']}ms "
        f"(expected ~{fault_audit['eu_partition_target_secs']}s)"
    )

if discovery_mode == "preseeded":
    untriggered.append(
        "cold_unknown_address_discovery (DISCOVERY_MODE=preseeded tests full-directory propagation; "
        "run with DISCOVERY_MODE=cold for sparse-seed discovery)"
    )
elif not binary_cold_flag:
    untriggered.append(
        "binary_unseeded_memory_lookup (DISCOVERY_MODE=cold restricted wire/gossip edges to 3 diverse seeds, "
        "but node binary lacks --cold-discovery flag so cluster.rs still pre-populates MemoryLookup/known_endpoints)"
    )

if total_shards == 0:
    untriggered.append("s2d_rs_fec_shard_push (shards_pushed_ok=0; propagation may have completed via fallback)")
if total_ds == 0:
    untriggered.append(
        "byzantine_n63_0x66_detection (double_signs_detected=0; n63 was not VRF-elected into W=5 during h=1..5)"
    )
if pre_fault["db_ge_heavy"] > 0:
    untriggered.append(
        f"pre_heavy_fault_isolation ({pre_fault['db_ge_heavy']}/{n_nodes} nodes already persisted h={heavy_h} prior to fault)"
    )

avg_deg = sum(peer_degs) / max(len(peer_degs), 1)
avg_dir = sum(dir_learned) / max(len(dir_learned), 1)
min_dir = min(dir_learned) if dir_learned else 0
max_dir = max(dir_learned) if dir_learned else 0

print(
    f"[NETNS-64-SUMMARY] mode={discovery_mode} converged={sum(1 for h in heights if h == target_h)}/{n_nodes} | "
    f"alive_gen_ok={alive_ok_count}/{n_nodes} fresh_status={fresh_status_count}/{n_nodes} "
    f"sqlite_h1..{target_h}_ok={sqlite_ok_count}/{n_nodes} | elapsed={elapsed}s | "
    f"avg_connected_peers={avg_deg:.1f} (min={min(peer_degs) if peer_degs else 0}, max={max(peer_degs) if peer_degs else 0}) | "
    f"peer_dir_learned(min/avg/max)={min_dir}/{avg_dir:.1f}/{max_dir} | "
    f"shards_ok={total_shards} pulls={total_pulls} busy={total_busy} fb74={total_fb74} "
    f"ds_0x66={total_ds} lagged={total_lag} | root0={(roots_ref[0][:12] if roots_ref else 'none')}"
)

print(
    f"[SQLITE-HEIGHT-AUDIT] heights=1..{target_h} verified across {sqlite_ok_count}/{n_nodes} DBs | "
    + " ".join(
        f"h{h}(hh={per_height_ref[h][0][:8]},body={per_height_ref[h][2][:8]})"
        for h in sorted(per_height_ref)
    )
)

print(
    f"[HEAVY-BLOCK-AUDIT] h={heavy_h} ledger_txs={heavy_body_tx_count_ref}/{expected_heavy_txs} | "
    f"tx_index_0xF0(min/max)={min(heavy_tx_index_counts) if heavy_tx_index_counts else 0}/"
    f"{max(heavy_tx_index_counts) if heavy_tx_index_counts else 0} | "
    f"body_bytes={heavy_body_bytes_ref or 0} B | "
    f"body_sha256={(per_height_ref[heavy_h][2][:16] if heavy_h in per_height_ref else 'missing')}"
)

print(
    f"[FAULT-AUDIT] pre_fault_sqlite(ge2={pre_fault['db_ge2']}/{n_nodes}, max_h={pre_fault['db_max_h']}<h{target_h}) | "
    f"kill9(n1_rc={fault_audit['kill_n1_rc']}/wait={fault_audit['kill_n1_wait_rc']}, "
    f"n5_rc={fault_audit['kill_n5_rc']}/wait={fault_audit['kill_n5_wait_rc']}, gen=2_alive=OK) | "
    f"eu_partition(down_rc={fault_audit['eu_down_rc']}, up_rc={fault_audit['eu_up_rc']}, "
    f"actual_ms={fault_audit['eu_partition_duration_ms']}, "
    f"pre_heal_max_h=eu:{fault_audit['eu_pre_heal_max_h']}/other:{fault_audit['non_eu_pre_heal_max_h']})"
)

print(
    f"[COVERAGE-AUDIT] mode={discovery_mode} (wire_K={boot_audit['wire_peer_degree']}, "
    f"boot_in_deg={boot_audit['total_in_deg_min']}..{boot_audit['total_in_deg_max']}, "
    f"cross_in_deg={boot_audit['cross_region_in_deg_min']}..{boot_audit['cross_region_in_deg_max']}, "
    f"n0_cross_in={boot_audit['n0_cross_region_in_deg']}) | "
    f"byzantine_0x66={'OBSERVED(' + str(total_ds) + ')' if total_ds > 0 else 'UNTRIGGERED'} | "
    f"untriggered_or_excluded={untriggered if untriggered else ['none']}"
)

if bad or not converged or total_lag != 0 or sqlite_ok_count != n_nodes or alive_ok_count != n_nodes or fresh_status_count != n_nodes:
    print(f"FAILURES ({len(bad)}): {bad[:16]} | converged={converged} lagged={total_lag}", file=sys.stderr)
    sys.exit(1)

print(
    f"[M3-WSL2-64NODE-NETNS-WAN] PASSED | mode={discovery_mode} | 64 independent Linux OS processes "
    f"(16 CN / 16 US / 16 EU / 16 SA, wire_K={boot_audit['wire_peer_degree']}, avg_deg={avg_deg:.1f}, "
    f"uniform_boot_in_deg=3, cross_in_deg=1) | h={target_h} in {elapsed}s | "
    f"h={heavy_h} verified({heavy_body_tx_count_ref} ML-DSA-44 txs, {heavy_body_bytes_ref} B, "
    f"shards_ok={total_shards} pulls={total_pulls} busy={total_busy} fb74={total_fb74}) | "
    f"2x kill-9(gen=2)+EU partition({fault_audit['eu_partition_duration_ms']}ms) heal=OK | "
    f"64/64 SQLite h=1..{target_h} headers+bodies+4-JMT roots IDENTICAL | fresh_status=64/64 | lagged=0"
)
PY
