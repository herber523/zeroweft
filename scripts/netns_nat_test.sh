#!/usr/bin/env bash
# 5-netns offline NAT matrix test for real `zw` binaries.
#
# Topology:
#   ns_peer_a (192.168.10.2/24) -> ns_nat_a (192.168.10.1 | 203.0.113.10)
#                                         \
#                                       ns_wan (203.0.113.1/24: STUN :3478, Nostr :8080, Relay :51878)
#                                         /
#   ns_peer_b (192.168.20.2/24) -> ns_nat_b (192.168.20.1 | 203.0.113.20)
#
# Requirements: Linux root, iproute2, iptables, python3, and built `zw` binary.
# Usage: sudo ZW_BIN=./target/release/zw bash scripts/netns_nat_test.sh

set -euo pipefail

ZW_BIN="${ZW_BIN:-./target/debug/zw}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORKDIR="$(mktemp -d /tmp/zw-nat-matrix.XXXXXX)"
PIDS=()

cleanup() {
    set +e
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    for ns in ns_peer_a ns_peer_b ns_nat_a ns_nat_b ns_wan; do
        ip netns del "$ns" 2>/dev/null || true
    done
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "error: scripts/netns_nat_test.sh requires Linux network namespaces" >&2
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

setup_topology() {
    for ns in ns_wan ns_nat_a ns_nat_b ns_peer_a ns_peer_b; do
        ip netns add "$ns"
        ip netns exec "$ns" ip link set lo up
    done

    # Bridge in ns_wan so both NAT WAN interfaces share 203.0.113.0/24.
    ip netns exec ns_wan ip link add br_wan type bridge
    ip netns exec ns_wan ip addr add 203.0.113.1/24 dev br_wan
    ip netns exec ns_wan ip link set br_wan up

    # WAN <-> NAT A
    ip link add veth_wan_a type veth peer name veth_nata_wan
    ip link set veth_wan_a netns ns_wan
    ip link set veth_nata_wan netns ns_nat_a
    ip netns exec ns_wan ip link set veth_wan_a master br_wan up
    ip netns exec ns_nat_a ip addr add 203.0.113.10/24 dev veth_nata_wan
    ip netns exec ns_nat_a ip link set veth_nata_wan up

    # WAN <-> NAT B
    ip link add veth_wan_b type veth peer name veth_natb_wan
    ip link set veth_wan_b netns ns_wan
    ip link set veth_natb_wan netns ns_nat_b
    ip netns exec ns_wan ip link set veth_wan_b master br_wan up
    ip netns exec ns_nat_b ip addr add 203.0.113.20/24 dev veth_natb_wan
    ip netns exec ns_nat_b ip link set veth_natb_wan up

    # NAT A <-> Peer A
    ip link add veth_nata_lan type veth peer name veth_peera
    ip link set veth_nata_lan netns ns_nat_a
    ip link set veth_peera netns ns_peer_a
    ip netns exec ns_nat_a ip addr add 192.168.10.1/24 dev veth_nata_lan
    ip netns exec ns_nat_a ip link set veth_nata_lan up
    ip netns exec ns_peer_a ip addr add 192.168.10.2/24 dev veth_peera
    ip netns exec ns_peer_a ip link set veth_peera up
    ip netns exec ns_peer_a ip route add default via 192.168.10.1

    # NAT B <-> Peer B
    ip link add veth_natb_lan type veth peer name veth_peerb
    ip link set veth_natb_lan netns ns_nat_b
    ip link set veth_peerb netns ns_peer_b
    ip netns exec ns_nat_b ip addr add 192.168.20.1/24 dev veth_natb_lan
    ip netns exec ns_nat_b ip link set veth_natb_lan up
    ip netns exec ns_peer_b ip addr add 192.168.20.2/24 dev veth_peerb
    ip netns exec ns_peer_b ip link set veth_peerb up
    ip netns exec ns_peer_b ip route add default via 192.168.20.1

    for ns in ns_nat_a ns_nat_b; do
        ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1
    done
}

configure_nat() {
    local ns="$1"
    local mode="$2" # cone | symmetric
    local wan_if
    if [[ "$ns" == "ns_nat_a" ]]; then
        wan_if="veth_nata_wan"
    else
        wan_if="veth_natb_wan"
    fi
    ip netns exec "$ns" iptables -t nat -F
    ip netns exec "$ns" iptables -F
    # Drop unsolicited inbound WAN packets silently like a real home router.
    ip netns exec "$ns" iptables -A INPUT -i "$wan_if" -m conntrack --ctstate NEW -j DROP
    # Shorten unreplied UDP conntrack timeout so inbound collision does not poison hole punching for 30s.
    ip netns exec "$ns" sysctl -qw net.netfilter.nf_conntrack_udp_timeout=5 || true
    if [[ "$mode" == "symmetric" ]]; then
        ip netns exec "$ns" iptables -t nat -A POSTROUTING -o "$wan_if" -j MASQUERADE --random-fully
    else
        ip netns exec "$ns" iptables -t nat -A POSTROUTING -o "$wan_if" -j MASQUERADE
    fi
}

start_wan_services() {
    ip netns exec ns_wan python3 "$SCRIPT_DIR/mock_wan_services.py" \
        --bind 203.0.113.1 --stun-port 3478 --nostr-port 8080 \
        >"$WORKDIR/wan_services.log" 2>&1 &
    PIDS+=($!)

    ip netns exec ns_wan "$ZW_BIN" relay --listen 203.0.113.1:51878 \
        >"$WORKDIR/relay.log" 2>&1 &
    PIDS+=($!)
    sleep 0.5
}

write_peer_configs() {
    local relay_url="$1" # empty for no relay
    local cfg_a="$WORKDIR/peer_a/node.toml"
    local cfg_b="$WORKDIR/peer_b/node.toml"
    mkdir -p "$WORKDIR/peer_a" "$WORKDIR/peer_b"
    rm -f "$cfg_a" "$cfg_b"

    "$ZW_BIN" init --config "$cfg_a" --force >/dev/null
    local secret
    secret="$(grep '^network_secret' "$cfg_a" | cut -d'"' -f2)"
    "$ZW_BIN" init --config "$cfg_b" --network-secret "$secret" --force >/dev/null

    local id_a id_b
    id_a="$("$ZW_BIN" id --config "$cfg_a" | awk '/^node_id:/ {print $2}')"
    id_b="$("$ZW_BIN" id --config "$cfg_b" | awk '/^node_id:/ {print $2}')"
    IP_A="$("$ZW_BIN" id --config "$cfg_a" | awk '/^ipv4:/ {print $2}')"
    IP_B="$("$ZW_BIN" id --config "$cfg_b" | awk '/^ipv4:/ {print $2}')"

    for f in "$cfg_a" "$cfg_b"; do
        sed -i 's/dht = true/dht = false/' "$f"
        sed -i 's|nostr_relays = .*|nostr_relays = ["ws://203.0.113.1:8080"]|' "$f"
        if [[ -n "$relay_url" ]]; then
            echo "relay_url = \"$relay_url\"" >>"$f"
        fi
    done

    "$ZW_BIN" add "$id_b" --name peer-b --config "$cfg_a" >/dev/null
    "$ZW_BIN" add "$id_a" --name peer-a --config "$cfg_b" >/dev/null
}

start_peers() {
    ip netns exec ns_peer_a env ZW_STUN_SERVERS=203.0.113.1:3478 \
        "$ZW_BIN" up --config "$WORKDIR/peer_a/node.toml" >"$WORKDIR/peer_a.log" 2>&1 &
    PID_A=$!
    PIDS+=("$PID_A")

    ip netns exec ns_peer_b env ZW_STUN_SERVERS=203.0.113.1:3478 \
        "$ZW_BIN" up --config "$WORKDIR/peer_b/node.toml" >"$WORKDIR/peer_b.log" 2>&1 &
    PID_B=$!
    PIDS+=("$PID_B")
}

stop_peers() {
    for pid in "${PID_A:-}" "${PID_B:-}"; do
        [[ -n "$pid" ]] && kill "$pid" 2>/dev/null || true
    done
    sleep 0.5
}

wait_for_ping() {
    local tries="${1:-20}"
    for _ in $(seq 1 "$tries"); do
        if ip netns exec ns_peer_a ping -c 1 -W 1 "$IP_B" >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

run_case() {
    local name="$1"
    local nat_a="$2"
    local nat_b="$3"
    local relay_url="$4"
    local expect_path="$5"
    local strict="${6:-0}" # 1 = connectivity failure is a hard FAIL even without expect_path

    echo "=== Case: $name ==="
    configure_nat ns_nat_a "$nat_a"
    configure_nat ns_nat_b "$nat_b"
    write_peer_configs "$relay_url"
    start_peers

    local status_out
    if wait_for_ping 20; then
        status_out="$("$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" 2>&1 || true)"
        echo "$status_out"
        if [[ -n "$expect_path" ]] && ! echo "$status_out" | grep -q "$expect_path"; then
            echo "FAIL: $name expected path '$expect_path'" >&2
            stop_peers
            return 1
        fi
        echo "PASS: $name"
    else
        status_out="$("$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" 2>&1 || true)"
        echo "$status_out"
        echo "INFO/FAIL: $name did not establish connectivity"
        if [[ -n "$expect_path" || "$strict" == "1" ]]; then
            stop_peers
            return 1
        fi
    fi
    stop_peers
}

setup_topology
start_wan_services

# Case 1: Cone <-> Cone (NO RELAY)
run_case "Cone <-> Cone (NO RELAY)" cone cone "" "direct"

# Case 2: Cone <-> Symmetric (NO RELAY) - report direct punch result
run_case "Cone <-> Symmetric (NO RELAY)" cone symmetric "" ""

# Case 3: Symmetric <-> Symmetric (WITH RELAY)
run_case "Symmetric <-> Symmetric (WITH RELAY)" symmetric symmetric "ws://203.0.113.1:51878" "relayed"

# Case 4: UDP Blocked -> Unblocked ICE Upgrade
echo "=== Case: UDP Blocked -> Unblocked ICE Upgrade ==="
configure_nat ns_nat_a cone
configure_nat ns_nat_b cone
ip netns exec ns_nat_a iptables -A FORWARD -p udp -j DROP
write_peer_configs "ws://203.0.113.1:51878"
start_peers

wait_for_ping 20 || { echo "FAIL: initial relayed ping failed" >&2; exit 1; }
"$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" | grep -q "relayed" \
    || { echo "FAIL: expected relayed path while UDP blocked" >&2; exit 1; }

ip netns exec ns_nat_a iptables -D FORWARD -p udp -j DROP
upgraded=0
for _ in $(seq 1 25); do
    if "$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" | grep -q "direct"; then
        upgraded=1
        break
    fi
    sleep 1
done
[[ "$upgraded" -eq 1 ]] || { echo "FAIL: did not upgrade back to direct after unblocking UDP" >&2; exit 1; }
echo "PASS: UDP Blocked -> Unblocked ICE Upgrade"
stop_peers

# ---------------------------------------------------------------------------
# Degradation layer: hostile link conditions on top of the same topology.
# Each case must either keep connectivity (direct or relayed) or degrade
# gracefully to the relay path. Cases whose tooling is unavailable on the
# runner (tc/netem module, hashlimit) print SKIP instead of failing.
# ---------------------------------------------------------------------------

NETEM_OK=0
if command -v tc >/dev/null 2>&1 \
    && ip netns exec ns_wan tc qdisc add dev lo root netem delay 1ms 2>/dev/null; then
    ip netns exec ns_wan tc qdisc del dev lo root 2>/dev/null || true
    NETEM_OK=1
else
    echo "SKIP: tc/netem not available on this runner; netem degradation cases skipped"
fi

# Apply a netem qdisc on both NAT WAN egress interfaces.
apply_netem() {
    ip netns exec ns_nat_a tc qdisc replace dev veth_nata_wan root netem "$@"
    ip netns exec ns_nat_b tc qdisc replace dev veth_natb_wan root netem "$@"
}

clear_degradation() {
    ip netns exec ns_nat_a tc qdisc del dev veth_nata_wan root 2>/dev/null || true
    ip netns exec ns_nat_b tc qdisc del dev veth_natb_wan root 2>/dev/null || true
    for spec in "ns_peer_a veth_peera" "ns_peer_b veth_peerb" \
                "ns_nat_a veth_nata_lan" "ns_nat_a veth_nata_wan" \
                "ns_nat_b veth_natb_lan" "ns_nat_b veth_natb_wan"; do
        ip netns exec ${spec%% *} ip link set dev ${spec##* } mtu 1500 2>/dev/null || true
    done
}

if [[ "$NETEM_OK" -eq 1 ]]; then
    # Case 5: 80ms delay + 30ms jitter each way. Direct hole punch and
    # handshake must tolerate realistic WAN RTT; no relay to hide behind.
    apply_netem delay 80ms 30ms
    run_case "Degraded: delay 80ms jitter 30ms (NO RELAY)" cone cone "" "direct" 1
    clear_degradation

    # Case 6: 5% packet loss each way. Relay configured so the acceptable
    # outcomes are direct-with-retransmits or graceful relay fallback;
    # total connectivity loss is a FAIL.
    apply_netem loss 5%
    run_case "Degraded: loss 5% (relay fallback allowed)" cone cone \
        "ws://203.0.113.1:51878" "" 1
    clear_degradation
fi

# Case 7: MTU squeezed to 1280 on every link (PPPoE/tunnel-in-tunnel style).
# Connectivity must survive; large inner packets must fragment or clamp,
# not black-hole.
echo "=== Case: Degraded: MTU 1280 everywhere ==="
for spec in "ns_peer_a veth_peera" "ns_peer_b veth_peerb" \
            "ns_nat_a veth_nata_lan" "ns_nat_a veth_nata_wan" \
            "ns_nat_b veth_natb_lan" "ns_nat_b veth_natb_wan"; do
    ip netns exec ${spec%% *} ip link set dev ${spec##* } mtu 1280
done
run_case "Degraded: MTU 1280 (NO RELAY)" cone cone "" "direct" 1
clear_degradation

# Case 8: conntrack UDP timeout cut to 2s (aggressive home-router mapping
# expiry). Establish direct, idle past the timeout, then ping again:
# keepalives must hold the mapping or the path must re-establish.
echo "=== Case: Degraded: conntrack UDP timeout 2s + idle ==="
configure_nat ns_nat_a cone
configure_nat ns_nat_b cone
ip netns exec ns_nat_a sysctl -qw net.netfilter.nf_conntrack_udp_timeout=2 || true
ip netns exec ns_nat_b sysctl -qw net.netfilter.nf_conntrack_udp_timeout=2 || true
write_peer_configs ""
start_peers
wait_for_ping 20 || { echo "FAIL: initial ping before idle failed" >&2; exit 1; }
sleep 8
wait_for_ping 15 || { echo "FAIL: connectivity lost after idle past conntrack timeout" >&2; exit 1; }
echo "PASS: Degraded: conntrack UDP timeout 2s + idle"
stop_peers

# Case 9: UDP rate-limited at NAT A (ISP-style soft UDP throttling).
# 20 pps is below handshake+keepalive bursts; acceptable outcomes are a
# throttled direct path or fallback to the TCP/WebSocket relay.
echo "=== Case: Degraded: UDP rate limit 20pps at NAT A ==="
configure_nat ns_nat_a cone
configure_nat ns_nat_b cone
if ip netns exec ns_nat_a iptables -A FORWARD -p udp \
        -m hashlimit --hashlimit-above 20/sec --hashlimit-burst 40 \
        --hashlimit-mode srcip --hashlimit-name zw_udp_limit -j DROP 2>/dev/null; then
    write_peer_configs "ws://203.0.113.1:51878"
    start_peers
    if wait_for_ping 30; then
        "$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" || true
        echo "PASS: Degraded: UDP rate limit 20pps at NAT A"
    else
        echo "FAIL: no connectivity under UDP rate limit (relay fallback expected)" >&2
        stop_peers
        exit 1
    fi
    stop_peers
else
    echo "SKIP: iptables hashlimit not available on this runner"
fi

echo "All NAT matrix cases completed."
