#!/usr/bin/env bash
# Reproducible Linux netns comparison: zeroweft vs kernel WireGuard (optional).
#
# Sets up two isolated network namespaces linked by a veth pair, measures:
#   - ping RTT (avg ms)
#   - iperf3 TCP throughput (Mbps)
#   - iperf3 UDP throughput (Mbps)
#   - RSS memory (KB) for zeroweft (`zw`)
#
# Requirements: Linux root, iproute2, iputils-ping, iperf3, built `zw` binary.
# Optional: wireguard-tools (`wg`) + kernel WireGuard module.
# Usage: sudo ZW_BIN=./target/release/zw bash scripts/bench_vs_wireguard.sh

set -euo pipefail

ZW_BIN="${ZW_BIN:-./target/release/zw}"
DURATION="${BENCH_DURATION:-10}"
WORKDIR="$(mktemp -d /tmp/zw-bench.XXXXXX)"
PIDS=()

cleanup() {
    set +e
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    ip netns del ns_bench_a 2>/dev/null || true
    ip netns del ns_bench_b 2>/dev/null || true
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "error: scripts/bench_vs_wireguard.sh requires Linux network namespaces" >&2
    exit 1
fi
if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
    echo "error: must run as root (try: sudo $0)" >&2
    exit 1
fi
if [[ ! -x "$ZW_BIN" ]]; then
    echo "error: ZW_BIN=$ZW_BIN is not executable" >&2
    exit 1
fi
command -v iperf3 >/dev/null 2>&1 || { echo "error: iperf3 is required" >&2; exit 1; }

setup_netns() {
    ip netns add ns_bench_a
    ip netns add ns_bench_b
    ip link add veth_a type veth peer name veth_b
    ip link set veth_a netns ns_bench_a
    ip link set veth_b netns ns_bench_b
    ip netns exec ns_bench_a ip link set lo up
    ip netns exec ns_bench_b ip link set lo up
    ip netns exec ns_bench_a ip addr add 10.200.0.1/24 dev veth_a
    ip netns exec ns_bench_b ip addr add 10.200.0.2/24 dev veth_b
    ip netns exec ns_bench_a ip link set veth_a up
    ip netns exec ns_bench_b ip link set veth_b up
}

measure_path() {
    local label="$1"
    local target_ip="$2"
    local rss_kb="$3"

    local rtt tcp_mbps udp_mbps
    rtt="$(ip netns exec ns_bench_a ping -c 20 -i 0.1 -q "$target_ip" \
        | awk -F'/' '/rtt|round-trip/ {printf "%.2f ms", $5}')"

    ip netns exec ns_bench_b iperf3 -s -1 -D >/dev/null 2>&1
    sleep 0.3
    tcp_mbps="$(ip netns exec ns_bench_a iperf3 -c "$target_ip" -t "$DURATION" -J \
        | python3 -c "import json,sys; d=json.load(sys.stdin); bps=d['end']['sum_received']['bits_per_second']; print(f'{bps/1e6:.1f} Mbps')")"

    ip netns exec ns_bench_b iperf3 -s -1 -D >/dev/null 2>&1
    sleep 0.3
    udp_mbps="$(ip netns exec ns_bench_a iperf3 -c "$target_ip" -u -b 0 -t "$DURATION" -J \
        | python3 -c "import json,sys; d=json.load(sys.stdin); s=d['end']['sum']; bps=s['bits_per_second']; loss=s.get('lost_percent', 0.0); print(f'{bps/1e6:.1f} Mbps ({loss:.1f}% loss)')")"

    printf "| %s | %s | %s | %s | %s |\n" "$label" "$rtt" "$tcp_mbps" "$udp_mbps" "$rss_kb"
}

run_zeroweft() {
    mkdir -p "$WORKDIR/a" "$WORKDIR/b"
    "$ZW_BIN" init --config "$WORKDIR/a/node.toml" --force >/dev/null
    local secret
    secret="$(grep '^network_secret' "$WORKDIR/a/node.toml" | cut -d'"' -f2)"
    "$ZW_BIN" init --config "$WORKDIR/b/node.toml" --network-secret "$secret" --force >/dev/null
    local id_a id_b ip_b
    id_a="$("$ZW_BIN" id --config "$WORKDIR/a/node.toml" | awk '/^node_id:/ {print $2}')"
    id_b="$("$ZW_BIN" id --config "$WORKDIR/b/node.toml" | awk '/^node_id:/ {print $2}')"
    ip_b="$("$ZW_BIN" id --config "$WORKDIR/b/node.toml" | awk '/^ipv4:/ {print $2}')"

    for f in "$WORKDIR/a/node.toml" "$WORKDIR/b/node.toml"; do
        sed -i 's/dht = true/dht = false/' "$f"
        sed -i 's/nostr_relays = .*/nostr_relays = []/' "$f"
        sed -i 's/^\[interface\]/[interface]\nlisten_port = 51877/' "$f"
    done
    "$ZW_BIN" add "$id_b" --name b --endpoint 10.200.0.2:51877 --config "$WORKDIR/a/node.toml" >/dev/null
    "$ZW_BIN" add "$id_a" --name a --endpoint 10.200.0.1:51877 --config "$WORKDIR/b/node.toml" >/dev/null

    ip netns exec ns_bench_a "$ZW_BIN" up --config "$WORKDIR/a/node.toml" >"$WORKDIR/a.log" 2>&1 &
    local pid_a=$!
    PIDS+=("$pid_a")
    ip netns exec ns_bench_b "$ZW_BIN" up --config "$WORKDIR/b/node.toml" >"$WORKDIR/b.log" 2>&1 &
    local pid_b=$!
    PIDS+=("$pid_b")

    for _ in $(seq 1 20); do
        if ip netns exec ns_bench_a ping -c 1 -W 1 "$ip_b" >/dev/null 2>&1; then
            break
        fi
        sleep 0.5
    done
    local rss_kb
    rss_kb="$(ps -o rss= -p "$pid_a" | tr -d ' ') KB"
    measure_path "zeroweft (userspace PQ)" "$ip_b" "$rss_kb"
    kill "$pid_a" "$pid_b" 2>/dev/null || true
    wait "$pid_a" "$pid_b" 2>/dev/null || true
}

run_wireguard() {
    if ! command -v wg >/dev/null 2>&1; then
        echo "| WireGuard (kernel) | SKIP (`wg` not installed) | - | - | - |"
        return
    fi
    local key_a pub_a key_b pub_b
    key_a="$(wg genkey)"
    pub_a="$(echo "$key_a" | wg pubkey)"
    key_b="$(wg genkey)"
    pub_b="$(echo "$key_b" | wg pubkey)"

    ip netns exec ns_bench_a ip link add wg0 type wireguard
    ip netns exec ns_bench_b ip link add wg0 type wireguard
    echo "$key_a" >"$WORKDIR/wg_a.key"
    echo "$key_b" >"$WORKDIR/wg_b.key"
    ip netns exec ns_bench_a wg set wg0 private-key "$WORKDIR/wg_a.key" listen-port 51820 \
        peer "$pub_b" endpoint 10.200.0.2:51820 allowed-ips 10.201.0.2/32
    ip netns exec ns_bench_b wg set wg0 private-key "$WORKDIR/wg_b.key" listen-port 51820 \
        peer "$pub_a" endpoint 10.200.0.1:51820 allowed-ips 10.201.0.1/32
    ip netns exec ns_bench_a ip addr add 10.201.0.1/24 dev wg0
    ip netns exec ns_bench_b ip addr add 10.201.0.2/24 dev wg0
    ip netns exec ns_bench_a ip link set wg0 mtu 1280 up
    ip netns exec ns_bench_b ip link set wg0 mtu 1280 up

    measure_path "WireGuard (kernel)" "10.201.0.2" "kernel"
}

setup_netns
echo "| Implementation | Avg RTT | TCP Throughput | UDP Throughput | RSS |"
echo "| --- | --- | --- | --- | --- |"
measure_path "veth baseline" "10.200.0.2" "n/a"
run_zeroweft
run_wireguard
