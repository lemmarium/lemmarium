#!/usr/bin/env bash
set -euo pipefail

# Lemmarium M3 64-Node Real Linux Kernel Multi-Process Global WAN Stress Test (`v1.0.0-rc15`)
#
# Launches **64 independent OS `lemmarium_p2p_node` processes** inside **64 isolated Linux
# network namespaces** (`lmr64_n0..lmr64_n63`) across 4 continents (`16 CN / 16 US / 16 EU / 16 SA`),
# interconnected via 4 continental Linux bridges + `lmr64_router` with real kernel:
#   - `tc tbf rate 40mbit burst 1mbit` per node (40 Mbps home broadband)
#   - `tc netem` continental propagation delays (`30 / 200 / 500 / 1,000 ms` RTT) + realistic loss
#   - `ethtool -K ... gso off tso off gro off tx-udp-segmentation off` (real 1200-1500 B L2 UDP frames)
#   - Tuned sparse Geo-RTT overlay (`K = 10`: 7 intra-continent + 3 cross-continent bridges)
#   - Tuned per-process Tokio worker threads (`--worker-threads 2`) & WSL2 kernel limits (`inotify/neigh`)
#   - `W = 5` rotating BFT witnesses, 1 Byzantine equivocator (`n63`), medium-heavy `~1.54 MiB`
#     (`400` first-spend `ML-DSA-44` txs, `6 + 2` Cauchy RS-FEC) block at `h = 3`, live double fault
#     (`kill -9` on 2 nodes + hard EU continental partition) + ext4 SQLite/WAL recovery + heal!

BIN="${1:-/tmp/lmr_wsl_target/release/lemmarium_p2p_node}"
N_NODES=64
WORK_DIR="/tmp/lmr64_netns_stress_$$"
PIDS=()

cleanup() {
    set +e
    for pid in "${PIDS[@]:-}"; do
        kill -9 "$pid" 2>/dev/null || true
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

# 2. Generate 64-node sparse Geo-RTT cluster.json (K = 10: 7 intra-continent + 3 cross-continent bridges,
#    plus decentralized 3-peer gossip bootstrap per node so no single node suffers a startup join storm!)
python3 - "$WORK_DIR/cluster.json" << 'PY'
import json, sys

N = 64
subnets = [1, 2, 3, 4]
nodes = []
for i in range(N):
    c = i % 4
    loc = i // 4  # 0..16 within continent
    ip = f"10.64.{subnets[c]}.{10 + loc}:19640"

    # Sparse /lemmarium/wire/1 peers: 7 intra-continent + 3 cross-continent bridges (1 per remote continent)
    peers = set()
    for step in (1, 2, 3, 5, 8, 11, 15):
        nb = ((loc + step) % 16) * 4 + c
        if nb != i:
            peers.add(nb)
    for rc in range(4):
        if rc != c:
            nb = ((loc * 3 + rc * 5) % 16) * 4 + rc
            peers.add(nb)

    # Decentralized 3-peer gossip bootstrap (2 intra-continent + 1 cross-continent)
    boot = []
    if i >= 4:
        boot.append(i - 4)
    if i >= 8:
        boot.append(i - 8)
    if i >= 1:
        boot.append((i * 7) % i)
    if not boot:
        boot = [1, 2, 4]

    nodes.append({
        "idx": i,
        "addr": ip,
        "is_archive": i < 8,
        "byzantine": "equivocate" if i == N - 1 else "",
        "peers": sorted(peers),
        "gossip_bootstrap": sorted(set(boot) - {i}),
    })

cfg = {
    "witness_count": 5,
    "target_height": 5,
    "round_timeout_ms": 14000,
    "block_interval_ms": 1200,
    "heavy_block_height": 3,
    "heavy_block_tx_count": 400,  # ~1.54 MiB (400 ML-DSA-44 first-spend txs -> 6+2 Cauchy RS-FEC!)
    "nodes": nodes,
}
with open(sys.argv[1], "w") as f:
    json.dump(cfg, f, indent=2)
PY

echo "[NETNS-64] Pre-generating shared ~1.54 MiB (400 ML-DSA-44 txs) BlockBody CBOR once..."
"$BIN" --cluster "$WORK_DIR/cluster.json" --gen-heavy-body "$WORK_DIR/heavy_body.cbor"

echo "[NETNS-64] Launching 64 independent OS lemmarium_p2p_node processes (--worker-threads 2, sparse K=10, n63=Byzantine)..."
START_TS=$(date +%s)
for ((i = 0; i < N_NODES; i++)); do
    ip netns exec "lmr64_n${i}" "$BIN" \
        --index "$i" \
        --cluster "$WORK_DIR/cluster.json" \
        --data-dir "$WORK_DIR/data/n${i}" \
        --status-out "$WORK_DIR/status/n${i}.json" \
        --heavy-body-file "$WORK_DIR/heavy_body.cbor" \
        --worker-threads 2 \
        --max-run-secs 210 > "$WORK_DIR/logs/n${i}.log" 2>&1 &
    PIDS+=("$!")
done

get_height() {
    local f="$WORK_DIR/status/n${1}.json"
    if [[ -f "$f" ]]; then
        grep -m1 '"latest_height"' "$f" | tr -dc '0-9' || echo 0
    else
        echo 0
    fi
}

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
                if v > max_rss: max_rss = v
            elif line.startswith("Threads:"):
                thr += int(line.split()[1])
    sr = f"/proc/{p}/smaps_rollup"
    if os.path.exists(sr):
        with open(sr) as f:
            for line in f:
                if line.startswith("Pss:"):
                    pss_kb += int(line.split()[1])
                    break
print(f"[RES-{label}] alive={alive}/64 | total_PSS={pss_kb/1024:.1f} MiB ({pss_kb/max(alive,1)/1024:.1f} MiB/proc) | total_RSS={rss_kb/1024:.1f} MiB | max_RSS={max_rss/1024:.1f} MiB | total_threads={thr} ({thr/max(alive,1):.1f}/proc)")
PY
}

# 3. Wait until >= 58/64 nodes reach h >= 2 before injecting double fault
echo "[NETNS-64] Waiting for 64-node sparse global cluster to reach h >= 2..."
for _ in $(seq 1 90); do
    ge2=0
    for ((i = 0; i < N_NODES; i++)); do
        h=$(get_height "$i")
        if [[ "${h:-0}" -ge 2 ]]; then ge2=$((ge2 + 1)); fi
    done
    if [[ "$ge2" -ge 58 ]]; then
        break
    fi
    sleep 1
done
elapsed=$(($(date +%s) - START_TS))
echo "[NETNS-64] Pre-fault progress: ${ge2}/64 nodes at h>=2 (elapsed=${elapsed}s)"
sample_cluster_resources "PRE_FAULT"

# 4. Inject LIVE DOUBLE FAULT: kill -9 n1 (US) & n5 (US) + HARD EU CONTINENTAL PARTITION (16 EU nodes isolated!)
echo "[FAULT-64] Injecting DOUBLE FAULT: kill -9 n1 & n5 (US) + HARD EU CONTINENTAL PARTITION (16 EU nodes offline)!"
kill -9 "${PIDS[1]}" 2>/dev/null || true
kill -9 "${PIDS[5]}" 2>/dev/null || true
ip netns exec lmr64_router ip link set v64_rt_eu down
sleep 6

# 5. HEAL: Restart n1 & n5 from ext4 SQLite+WAL & restore EU continental trunk!
echo "[HEAL-64] Restarting n1 & n5 from ext4 SQLite+WAL & restoring EU continental trunk (v64_rt_eu UP)..."
ip netns exec lmr64_router ip link set v64_rt_eu up
for r_idx in 1 5; do
    ip netns exec "lmr64_n${r_idx}" "$BIN" \
        --index "$r_idx" \
        --cluster "$WORK_DIR/cluster.json" \
        --data-dir "$WORK_DIR/data/n${r_idx}" \
        --status-out "$WORK_DIR/status/n${r_idx}.json" \
        --heavy-body-file "$WORK_DIR/heavy_body.cbor" \
        --worker-threads 2 \
        --max-run-secs 160 > "$WORK_DIR/logs/n${r_idx}_restarted.log" 2>&1 &
    PIDS[$r_idx]="$!"
done

echo "[NETNS-64] Waiting for all 64 OS processes across CN/US/EU/SA to converge to h=5 (including ~1.54 MiB ML-DSA-44 h=3 RS-FEC)..."
CONVERGED=0
PEAK_SAMPLED=0
for tick in $(seq 1 140); do
    c3=0; c5=0; min_h=999; max_h=0
    for ((i = 0; i < N_NODES; i++)); do
        h=$(get_height "$i")
        h=${h:-0}
        if [[ "$h" -ge 3 ]]; then c3=$((c3 + 1)); fi
        if [[ "$h" -ge 5 ]]; then c5=$((c5 + 1)); fi
        if [[ "$h" -lt "$min_h" ]]; then min_h="$h"; fi
        if [[ "$h" -gt "$max_h" ]]; then max_h="$h"; fi
    done
    if [[ "$c3" -ge 48 && "$PEAK_SAMPLED" -eq 0 ]]; then
        sample_cluster_resources "POST_HEAVY_H3"
        PEAK_SAMPLED=1
    fi
    if [[ $((tick % 5)) -eq 0 || "$c5" -eq "$N_NODES" ]]; then
        el=$(($(date +%s) - START_TS))
        echo "  [t=${el}s] min_h=${min_h} max_h=${max_h} | >=h3(1.54MiB): ${c3}/64 | ==h5: ${c5}/64"
    fi
    if [[ "$c5" -eq "$N_NODES" ]]; then
        CONVERGED=1
        break
    fi
    sleep 1
done

sample_cluster_resources "FINAL_H5"

# 6. Strict 64/64 state root parity, lag=0, RS-FEC & sync audit
python3 - "$WORK_DIR/status" "$N_NODES" "$CONVERGED" "$(($(date +%s) - START_TS))" << 'PY'
import json, os, sys

status_dir = sys.argv[1]
n = int(sys.argv[2])
converged = int(sys.argv[3])
elapsed = int(sys.argv[4])

roots_ref = None
total_shards = total_pulls = total_busy = total_fb74 = total_ds = total_lag = 0
peer_degs = []
heights = []
bad = []

for i in range(n):
    path = os.path.join(status_dir, f"n{i}.json")
    if not os.path.exists(path):
        bad.append(f"n{i}: missing status")
        continue
    d = json.load(open(path))
    h = d["latest_height"]
    heights.append(h)
    roots = d["state_roots_hex"]
    total_shards += d["shards_pushed_ok"]
    total_pulls += d["shard_pulls_sent"]
    total_busy += d["shard_pulls_busy"]
    total_fb74 += d["block_fallbacks_0x74"]
    total_ds += d["double_signs_detected"]
    total_lag += d["gossip_blk_lagged"] + d["gossip_tx_lagged"]
    peer_degs.append(d["connected_peers"])
    if h != 5:
        bad.append(f"n{i}: height={h} != 5")
    if roots_ref is None:
        roots_ref = roots
    elif roots != roots_ref:
        bad.append(f"n{i}: 4-JMT root mismatch {roots[0][:12]} != {roots_ref[0][:12]}")

avg_deg = sum(peer_degs) / max(len(peer_degs), 1)
print(
    f"[NETNS-64-SUMMARY] converged={sum(1 for h in heights if h == 5)}/{n} | elapsed={elapsed}s | "
    f"avg_connected_peers={avg_deg:.1f} (min={min(peer_degs) if peer_degs else 0}, max={max(peer_degs) if peer_degs else 0}) | "
    f"shards_ok={total_shards} pulls={total_pulls} busy={total_busy} fb74={total_fb74} ds_0x66={total_ds} lagged={total_lag} | "
    f"root0={(roots_ref[0][:12] if roots_ref else 'none')}"
)

if bad or not converged or total_lag != 0:
    print("FAILURES:", bad[:12], f"lagged={total_lag}")
    sys.exit(1)

print(
    f"[M3-WSL2-64NODE-NETNS-WAN] PASSED | 64 independent Linux OS processes (16 CN / 16 US / 16 EU / 16 SA, "
    f"sparse K=10 avg_deg={avg_deg:.1f}, --worker-threads 2, 200/500/1000ms tc netem + 40Mbps TBF) | "
    f"h=5 in {elapsed}s | ~1.54MiB ML-DSA-44 h=3 RS-FEC (shards_ok={total_shards} pulls={total_pulls} busy={total_busy} fb74={total_fb74}) | "
    f"2x kill-9 + 16-node EU partition heal=OK | 64/64 4-JMT roots IDENTICAL | lagged=0"
)
PY
