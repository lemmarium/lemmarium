#!/usr/bin/env bash
set -euo pipefail

# Lemmarium M3 Real Linux Kernel Multi-Process Global WAN Stress Test
# Uses real Linux `ip netns`, `veth`, `bridge`, `tc tbf (40 Mbps/node)`, and `tc netem`
# to emulate 4 continents (CN / US / EU / SA) with real kernel RTTs:
#   - Intra-continent: ~30 ms
#   - CN <-> US:       ~200 ms (~1.4% RTT loss)
#   - CN <-> EU:       ~500 ms (~1.5% RTT loss)
#   - EU <-> SA:       ~1000 ms (~1.7% RTT loss)
# Launches 8 independent OS `lemmarium-node` processes (1 Byzantine equivocator),
# injects a heavy ML-DSA-44 block (~3.1 MiB, RS-FEC) at height 4, executes a live `kill -9`
# + hard European continental partition + SQLite/WAL crash-restart + heal, and asserts
# 8/8 identical 4-JMT state roots at height 6 with ZERO `Event::Lagged`.

# Override with $1 if built in a custom target dir (e.g. /tmp/lmr_wsl_target/release/lemmarium-node).
BIN="${1:-${HOME}/lmr_wsl_target/release/lemmarium-node}"
WORK_DIR="/tmp/lmr_netns_stress_$$"
PIDS=()

cleanup() {
    set +e
    for pid in "${PIDS[@]:-}"; do
        kill -9 "$pid" 2>/dev/null || true
    done
    # Kill any restarted child processes inside our namespaces
    for i in 0 1 2 3 4 5 6 7; do
        ip netns pids "lmr_n${i}" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
        ip netns del "lmr_n${i}" 2>/dev/null || true
    done
    ip netns del "lmr_router" 2>/dev/null || true
    for br in lmr_br_cn lmr_br_us lmr_br_eu lmr_br_sa; do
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

# Ensure clean slate if a prior run crashed
for i in 0 1 2 3 4 5 6 7; do
    ip netns del "lmr_n${i}" 2>/dev/null || true
done
ip netns del "lmr_router" 2>/dev/null || true
for br in lmr_br_cn lmr_br_us lmr_br_eu lmr_br_sa; do
    ip link del "$br" 2>/dev/null || true
done

mkdir -p "$WORK_DIR/data" "$WORK_DIR/status" "$WORK_DIR/logs"

echo "[NETNS] Creating 4 continental bridges + Linux router namespace (lmr_router)..."
ip netns add lmr_router
ip netns exec lmr_router ip link set lo up
ip netns exec lmr_router sysctl -q -w net.ipv4.ip_forward=1

setup_continent() {
    local reg="$1"
    local subnet="$2"
    shift 2
    local br="lmr_br_${reg}"
    local v_br="v_br_${reg}"
    local v_rt="v_rt_${reg}"

    ip link add "$br" type bridge
    ip link set "$br" up

    ip link add "$v_br" type veth peer name "$v_rt"
    ip link set "$v_br" master "$br"
    ip link set "$v_br" up
    ethtool -K "$v_br" gso off tso off gro off tx-udp-segmentation off 2>/dev/null || true

    ip link set "$v_rt" netns lmr_router
    ip netns exec lmr_router ip addr add "10.10.${subnet}.1/24" dev "$v_rt"
    ip netns exec lmr_router ip link set "$v_rt" up
    ip netns exec lmr_router ethtool -K "$v_rt" gso off tso off gro off tx-udp-segmentation off 2>/dev/null || true
    # Apply real Linux kernel intercontinental delay + packet loss on router trunk
    ip netns exec lmr_router tc qdisc add dev "$v_rt" root netem "$@"
}

# Exact pairwise RTT = 15ms (src NIC) + trunk(dst) + 15ms (dst NIC) + trunk(src):
#   CN <-> US: 15 + 105 + 15 + 65  = 200 ms (~1.4% RTT loss)
#   CN <-> EU: 15 + 105 + 15 + 365 = 500 ms (~1.5% RTT loss)
#   EU <-> SA: 15 + 365 + 15 + 605 = 1000 ms (~1.7% RTT loss, inside BBRv3 2.0% LOSS_THRESH!)
# Note: Use constant fiber propagation delay + `limit 4000` (avoiding `tc netem` per-packet random
# jitter reordering which scrambles +/-60 packets at 40 Mbps!); real queuing jitter comes from TBF!
setup_continent cn 1 delay 105ms loss 0.7% limit 4000
setup_continent us 2 delay 65ms loss 0.7% limit 4000
setup_continent eu 3 delay 365ms loss 0.8% limit 4000
setup_continent sa 4 delay 605ms loss 0.9% limit 4000

setup_node_ns() {
    local idx="$1"
    local reg="$2"
    local subnet="$3"
    local host="$4"
    local ns="lmr_n${idx}"
    local br="lmr_br_${reg}"
    local v_host="v_hb_${idx}"
    local v_ns="eth0"

    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up

    ip link add "$v_host" type veth peer name "v_ns_${idx}"
    ip link set "$v_host" master "$br"
    ip link set "$v_host" up
    ethtool -K "$v_host" gso off tso off gro off tx-udp-segmentation off 2>/dev/null || true

    ip link set "v_ns_${idx}" netns "$ns"
    ip netns exec "$ns" ip link set "v_ns_${idx}" name "$v_ns"
    ip netns exec "$ns" ip addr add "10.10.${subnet}.${host}/24" dev "$v_ns"
    ip netns exec "$ns" ip link set "$v_ns" up
    # Disable virtual `veth` UDP GSO/GRO super-frames so `tc tbf` & `tc netem` emulate real physical
    # 1200-1500 B L2 UDP packets instead of dropping 64 KiB (50-packet) QUIC bursts in a single roll!
    ip netns exec "$ns" ethtool -K "$v_ns" gso off tso off gro off tx-udp-segmentation off 2>/dev/null || true
    ip netns exec "$ns" ip route add default via "10.10.${subnet}.1"

    # Per-node 40 Mbps home broadband uplink cap (TBF with 1mbit=128KiB burst > 64KiB BBRv3 IW!) + 15 ms intra-continent access delay!
    ip netns exec "$ns" tc qdisc add dev "$v_ns" root handle 1: tbf rate 40mbit burst 1mbit latency 200ms
    ip netns exec "$ns" tc qdisc add dev "$v_ns" parent 1:1 handle 10: netem delay 15ms limit 4000
}

# 8 nodes across 4 continents (2 per continent)
setup_node_ns 0 cn 1 10
setup_node_ns 1 us 2 11
setup_node_ns 2 eu 3 12
setup_node_ns 3 sa 4 13
setup_node_ns 4 cn 1 14
setup_node_ns 5 us 2 15
setup_node_ns 6 eu 3 16
setup_node_ns 7 sa 4 17

echo "[NETNS] Verifying real Linux kernel continental RTTs via ICMP ping:"
echo -n "  CN(n0) <-> CN(n4) [intra ~30ms]:  "
ip netns exec lmr_n0 ping -c 3 -i 0.2 -q 10.10.1.14 | tail -n 1
echo -n "  CN(n0) <-> US(n1) [~200ms]:       "
ip netns exec lmr_n0 ping -c 3 -i 0.3 -q 10.10.2.11 | tail -n 1
echo -n "  CN(n0) <-> EU(n2) [~500ms]:       "
ip netns exec lmr_n0 ping -c 3 -i 0.6 -q 10.10.3.12 | tail -n 1
echo -n "  EU(n2) <-> SA(n3) [~1000ms]:      "
ip netns exec lmr_n2 ping -c 3 -i 1.1 -q 10.10.4.13 | tail -n 1

cat > "$WORK_DIR/cluster.json" <<'EOF'
{
  "witness_count": 5,
  "target_height": 6,
  "round_timeout_ms": 8000,
  "block_interval_ms": 600,
  "heavy_block_height": 4,
  "heavy_block_tx_count": 800,
  "nodes": [
    { "idx": 0, "addr": "10.10.1.10:9000", "is_archive": true,  "byzantine": "honest" },
    { "idx": 1, "addr": "10.10.2.11:9001", "is_archive": true,  "byzantine": "honest" },
    { "idx": 2, "addr": "10.10.3.12:9002", "is_archive": true,  "byzantine": "honest" },
    { "idx": 3, "addr": "10.10.4.13:9003", "is_archive": true,  "byzantine": "honest" },
    { "idx": 4, "addr": "10.10.1.14:9004", "is_archive": true,  "byzantine": "honest" },
    { "idx": 5, "addr": "10.10.2.15:9005", "is_archive": true,  "byzantine": "honest" },
    { "idx": 6, "addr": "10.10.3.16:9006", "is_archive": true,  "byzantine": "honest" },
    { "idx": 7, "addr": "10.10.4.17:9007", "is_archive": true,  "byzantine": "equivocate" }
  ]
}
EOF

cat > "$WORK_DIR/node.json" <<'EOF'
{
  "runtime": {
    "max_run_secs": 180
  }
}
EOF

launch_node() {
    local idx="$1"
    mkdir -p "$WORK_DIR/data/n${idx}"
    ip netns exec "lmr_n${idx}" "$BIN" \
        --config "$WORK_DIR/node.json" \
        --index "$idx" \
        --cluster "$WORK_DIR/cluster.json" \
        --data-dir "$WORK_DIR/data/n${idx}" \
        --status-out "$WORK_DIR/status/n${idx}.json" \
        >"$WORK_DIR/logs/n${idx}.log" 2>&1 &
    local pid=$!
    PIDS[$idx]=$pid
}

echo "[NETNS] Launching 8 real independent OS lemmarium-node processes (n7=Byzantine equivocator, h=4 ~3.1 MiB ML-DSA-44 block)..."
T_START=$(date +%s)
for i in 0 1 2 3 4 5 6 7; do
    launch_node "$i"
done

get_height() {
    local f="$WORK_DIR/status/n${1}.json"
    if [[ -f "$f" ]]; then
        python3 -c 'import json, sys
with open(sys.argv[1]) as fh:
    print(json.load(fh)["latest_height"])' "$f" 2>/dev/null || echo 0
    else
        echo 0
    fi
}

# Wait for honest nodes to reach height >= 2 (before fault injection)
echo "[NETNS] Waiting for initial consensus to reach h>=2..."
for _ in $(seq 1 80); do
    h0=$(get_height 0)
    h1=$(get_height 1)
    h2=$(get_height 2)
    h3=$(get_height 3)
    if [[ "$h0" -ge 2 && "$h1" -ge 2 && "$h2" -ge 2 && "$h3" -ge 2 ]]; then
        echo "[NETNS] Reached pre-fault heights: n0=$h0 n1=$h1 n2=$h2 n3=$h3 (elapsed=$(( $(date +%s) - T_START ))s)"
        break
    fi
    sleep 0.5
done

# DOUBLE FAULT INJECTION:
# 1. Hard `kill -9` on US node n1 (tests crash-safe SQLite + WAL!)
# 2. Hard European continental partition (`v_rt_eu down`, cuts n2 & n6 off completely!)
echo "[FAULT] Injecting DOUBLE FAULT: kill -9 n1 (US) + HARD EU CONTINENTAL PARTITION (v_rt_eu DOWN)!"
kill -9 "${PIDS[1]}" 2>/dev/null || true
ip netns exec lmr_router ip link set v_rt_eu down
sleep 5

echo "[FAULT] Heights during 5s double fault: n0=$(get_height 0) n2(EU)=$(get_height 2) n3(SA)=$(get_height 3) n4=$(get_height 4) n6(EU)=$(get_height 6)"

# HEAL: restart n1 against exact disk SQLite/WAL + bring EU trunk back UP!
echo "[HEAL] Restarting n1 (US) from ext4 SQLite+WAL & restoring EU trunk (v_rt_eu UP)..."
launch_node 1
ip netns exec lmr_router ip link set v_rt_eu up

# Wait for ALL 8 OS processes to converge to target_height = 6!
echo "[NETNS] Waiting for all 8 OS processes across CN/US/EU/SA to converge to h=6 (including ~3.1 MiB h=4 & audit h=5)..."
CONVERGED=0
for tick in $(seq 1 180); do
    ALL_OK=1
    HS=""
    for i in 0 1 2 3 4 5 6 7; do
        hi=$(get_height "$i")
        HS="${HS}n${i}=${hi} "
        if [[ "$hi" -lt 6 ]]; then
            ALL_OK=0
        fi
    done
    if [[ $((tick % 8)) -eq 0 || "$ALL_OK" -eq 1 ]]; then
        echo "  [t=$(( $(date +%s) - T_START ))s] $HS"
    fi
    if [[ "$ALL_OK" -eq 1 ]]; then
        CONVERGED=1
        break
    fi
    sleep 0.5
done

echo "[NETNS] Final node diagnostics & strict verification:"
python3 - "$WORK_DIR" "$CONVERGED" <<'PYEOF'
import json, os, sys

work_dir = sys.argv[1]
converged = int(sys.argv[2])
snaps = {}
for i in range(8):
    p = os.path.join(work_dir, "status", f"n{i}.json")
    if not os.path.exists(p):
        print(f"MISSING status file for n{i}")
        sys.exit(1)
    with open(p) as f:
        snaps[i] = json.load(f)
    s = snaps[i]
    print(
        f"  n{i}: h={s['latest_height']} committed={s['blocks_committed']} "
        f"hs_ok={s['handshakes_ok']} hs_rej={s['handshakes_rejected']} "
        f"shards_ok={s['shards_pushed_ok']} pulls={s['shard_pulls_sent']} "
        f"busy={s['shard_upload_busy_replies']} fb74={s['block_fallbacks_0x74']} "
        f"ds={s['double_signs_detected']} blk_rx={s['gossip_blk_received']} "
        f"lag_blk={s['gossip_blk_lagged']} lag_tx={s['gossip_tx_lagged']} "
        f"peers={s['connected_peers']} root0={s['state_roots_hex'][0][:12]}"
    )

if converged != 1:
    print("FAIL: Not all 8 OS processes reached height 6!")
    for i in range(8):
        lp = os.path.join(work_dir, "logs", f"n{i}.log")
        if os.path.exists(lp):
            print(f"--- n{i}.log ---")
            with open(lp) as f:
                print(f.read()[-800:])
    sys.exit(1)

ref_roots = snaps[0]["state_roots_hex"]
total_ds = 0
total_shards = 0
for i in range(8):
    assert snaps[i]["latest_height"] == 6, f"n{i} height != 6"
    assert snaps[i]["state_roots_hex"] == ref_roots, f"n{i} state roots mismatch!"
    assert snaps[i]["gossip_blk_lagged"] == 0, f"n{i} gossip_blk_lagged != 0"
    assert snaps[i]["gossip_tx_lagged"] == 0, f"n{i} gossip_tx_lagged != 0"
    total_ds += snaps[i]["double_signs_detected"]
    total_shards += snaps[i]["shards_pushed_ok"]

assert total_ds >= 1, "Expected >= 1 real-UDP double-sign report against Byzantine n7!"
assert total_shards >= 1, "Expected >= 1 real-UDP S2d RS-FEC shard ingested for heavy h=4 block!"
print(f"\n[M3-WSL2-NETNS-WAN] PASSED | 8 real Linux OS processes across CN/US/EU/SA (200/500/1000ms tc netem + 40Mbps TBF) | h=6 | ~3.1MiB h=4 RS-FEC (shards_ok={total_shards}) | kill-9+WAL+EU-partition heal=OK | 0x66_reports={total_ds} | 8/8 4-JMT roots IDENTICAL | lagged=0")
PYEOF
