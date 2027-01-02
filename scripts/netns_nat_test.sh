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
    for ns in ns_peer_a ns_peer_b ns_nat_a ns_nat_b ns_nat_a2 ns_wan ns_client ns_exit ns_inet; do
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
    RELAY_PID=$!
    PIDS+=("$RELAY_PID")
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

dump_peer_logs() {
    for label in peer_a peer_b; do
        if [[ -f "$WORKDIR/${label}.log" ]]; then
            echo "--- ${label}.log (tail -n 20) ---" >&2
            tail -n 20 "$WORKDIR/${label}.log" >&2 || true
        fi
    done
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
            dump_peer_logs
            stop_peers
            return 1
        fi
        echo "PASS: $name"
    else
        status_out="$("$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" 2>&1 || true)"
        echo "$status_out"
        echo "INFO/FAIL: $name did not establish connectivity"
        if [[ -n "$expect_path" || "$strict" == "1" ]]; then
            dump_peer_logs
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

wait_for_ping 20 || { echo "FAIL: initial relayed ping failed" >&2; dump_peer_logs; exit 1; }
"$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" | grep -q "relayed" \
    || { echo "FAIL: expected relayed path while UDP blocked" >&2; dump_peer_logs; exit 1; }

ip netns exec ns_nat_a iptables -D FORWARD -p udp -j DROP
upgraded=0
for _ in $(seq 1 25); do
    if "$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" | grep -q "direct"; then
        upgraded=1
        break
    fi
    sleep 1
done
[[ "$upgraded" -eq 1 ]] || { echo "FAIL: did not upgrade back to direct after unblocking UDP" >&2; dump_peer_logs; exit 1; }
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
wait_for_ping 20 || { echo "FAIL: initial ping before idle failed" >&2; dump_peer_logs; exit 1; }
sleep 8
wait_for_ping 15 || { echo "FAIL: connectivity lost after idle past conntrack timeout" >&2; dump_peer_logs; exit 1; }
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
        dump_peer_logs
        stop_peers
        exit 1
    fi
    stop_peers
else
    echo "SKIP: iptables hashlimit not available on this runner"
fi

# ---------------------------------------------------------------------------
# Hostile layer: double NAT, mid-transfer mapping loss, reordering,
# relay death, and clock skew.
# ---------------------------------------------------------------------------

# Case 10: Double NAT on side A. Insert a second NAT namespace between
# ns_nat_a and the WAN: peer A -> NAT A (192.168.10/24) -> NAT A2
# (172.16.10/24) -> WAN. Hole punching must cross two mappings, or the
# relay fallback must carry it; no connectivity is a FAIL.
echo "=== Case: Hostile: double NAT on side A ==="
configure_nat ns_nat_b cone
ip netns add ns_nat_a2
ip netns exec ns_nat_a2 ip link set lo up
ip netns exec ns_nat_a2 sysctl -qw net.ipv4.ip_forward=1
ip netns exec ns_nat_a2 sysctl -qw net.netfilter.nf_conntrack_udp_timeout=5 || true
# Move the WAN-facing interface from NAT A to the new outer NAT A2.
ip netns exec ns_nat_a ip link set veth_nata_wan netns ns_nat_a2
ip netns exec ns_nat_a2 ip addr add 203.0.113.10/24 dev veth_nata_wan
ip netns exec ns_nat_a2 ip link set veth_nata_wan up
# Link NAT A (inner) to NAT A2 (outer) on 172.16.10.0/24.
ip link add veth_nata_mid type veth peer name veth_nata2_lan
ip link set veth_nata_mid netns ns_nat_a
ip link set veth_nata2_lan netns ns_nat_a2
ip netns exec ns_nat_a ip addr add 172.16.10.2/24 dev veth_nata_mid
ip netns exec ns_nat_a ip link set veth_nata_mid up
ip netns exec ns_nat_a ip route add default via 172.16.10.1
ip netns exec ns_nat_a2 ip addr add 172.16.10.1/24 dev veth_nata2_lan
ip netns exec ns_nat_a2 ip link set veth_nata2_lan up
# Inner NAT: masquerade toward A2, drop unsolicited inbound.
ip netns exec ns_nat_a iptables -t nat -F
ip netns exec ns_nat_a iptables -F
ip netns exec ns_nat_a iptables -A INPUT -i veth_nata_mid -m conntrack --ctstate NEW -j DROP
ip netns exec ns_nat_a sysctl -qw net.netfilter.nf_conntrack_udp_timeout=5 || true
ip netns exec ns_nat_a iptables -t nat -A POSTROUTING -o veth_nata_mid -j MASQUERADE
# Outer NAT: masquerade toward WAN, drop unsolicited inbound.
ip netns exec ns_nat_a2 iptables -A INPUT -i veth_nata_wan -m conntrack --ctstate NEW -j DROP
ip netns exec ns_nat_a2 iptables -t nat -A POSTROUTING -o veth_nata_wan -j MASQUERADE

write_peer_configs "ws://203.0.113.1:51878"
start_peers
double_nat_ok=0
if wait_for_ping 30; then
    "$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" || true
    double_nat_ok=1
fi
stop_peers
# Restore single-NAT topology regardless of outcome.
ip netns exec ns_nat_a ip route del default via 172.16.10.1 2>/dev/null || true
ip netns exec ns_nat_a ip link del veth_nata_mid 2>/dev/null || true
ip netns exec ns_nat_a2 ip link set veth_nata_wan netns ns_nat_a
ip netns exec ns_nat_a ip addr add 203.0.113.10/24 dev veth_nata_wan
ip netns exec ns_nat_a ip link set veth_nata_wan up
ip netns del ns_nat_a2 2>/dev/null || true
[[ "$double_nat_ok" -eq 1 ]] || { echo "FAIL: no connectivity through double NAT" >&2; dump_peer_logs; exit 1; }
echo "PASS: Hostile: double NAT on side A"

# Case 11: NAT mapping destroyed mid-transfer. Establish direct, start a
# continuous ping, then flush conntrack on both NATs (router reboot /
# mapping reclamation). The path must re-establish without restarting peers.
# If conntrack-tools is unavailable, fall back to changing NAT A's WAN
# address mid-transfer, which invalidates the mapping just as hard.
echo "=== Case: Hostile: mapping flushed mid-transfer ==="
configure_nat ns_nat_a cone
configure_nat ns_nat_b cone
write_peer_configs ""
start_peers
wait_for_ping 20 || { echo "FAIL: initial ping before mapping flush failed" >&2; dump_peer_logs; exit 1; }
ip netns exec ns_peer_a ping -i 0.2 -c 150 "$IP_B" >"$WORKDIR/midtransfer_ping.log" 2>&1 &
PING_PID=$!
sleep 2
if ip netns exec ns_nat_a conntrack -F >/dev/null 2>&1; then
    ip netns exec ns_nat_b conntrack -F >/dev/null 2>&1 || true
    echo "mapping loss simulated via conntrack -F"
    mapping_wait=20
else
    echo "conntrack-tools unavailable; simulating mapping loss via WAN address change"
    ip netns exec ns_nat_a ip addr del 203.0.113.10/24 dev veth_nata_wan
    ip netns exec ns_nat_a ip addr add 203.0.113.11/24 dev veth_nata_wan
    mapping_wait=30
fi
recovered=0
for _ in $(seq 1 "$mapping_wait"); do
    if ip netns exec ns_peer_a ping -c 1 -W 1 "$IP_B" >/dev/null 2>&1; then
        recovered=1
        break
    fi
    sleep 1
done
kill "$PING_PID" 2>/dev/null || true
wait "$PING_PID" 2>/dev/null || true
if [[ "$recovered" -eq 1 ]]; then
    echo "PASS: Hostile: mapping flushed mid-transfer"
else
    echo "FAIL: connectivity did not recover after mid-transfer mapping loss" >&2
    dump_peer_logs
    stop_peers
    exit 1
fi
stop_peers
# Restore NAT A WAN address if the fallback path changed it.
ip netns exec ns_nat_a ip addr del 203.0.113.11/24 dev veth_nata_wan 2>/dev/null || true
ip netns exec ns_nat_a ip addr add 203.0.113.10/24 dev veth_nata_wan 2>/dev/null || true

if [[ "$NETEM_OK" -eq 1 ]]; then
    # Case 12: Packet reordering + duplication (multipath / flaky Wi-Fi).
    # Replay window and session handling must absorb both; relay fallback
    # is acceptable, total loss is a FAIL.
    apply_netem delay 20ms reorder 25% 50% duplicate 10%
    run_case "Hostile: reorder 25% + duplicate 10% (relay fallback allowed)" \
        cone cone "ws://203.0.113.1:51878" "" 1
    clear_degradation
else
    echo "SKIP: reorder/duplicate case needs tc/netem"
fi

# Case 13: Relay dies mid-session. UDP blocked so traffic is relayed,
# then the relay process is killed and UDP unblocked: peers must switch
# to direct without restarting. Relay is restarted afterwards so later
# cases and cleanup see a consistent state.
echo "=== Case: Hostile: relay killed mid-session ==="
configure_nat ns_nat_a cone
configure_nat ns_nat_b cone
ip netns exec ns_nat_a iptables -A FORWARD -p udp -j DROP
write_peer_configs "ws://203.0.113.1:51878"
start_peers
wait_for_ping 20 || { echo "FAIL: initial relayed ping failed" >&2; dump_peer_logs; exit 1; }
"$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" | grep -q "relayed" \
    || { echo "FAIL: expected relayed path before relay kill" >&2; dump_peer_logs; exit 1; }
kill "$RELAY_PID" 2>/dev/null || true
sleep 2
ip netns exec ns_nat_a iptables -D FORWARD -p udp -j DROP
relay_death_ok=0
for _ in $(seq 1 30); do
    if ip netns exec ns_peer_a ping -c 1 -W 1 "$IP_B" >/dev/null 2>&1 \
        && "$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" 2>/dev/null | grep -q "direct"; then
        relay_death_ok=1
        break
    fi
    sleep 1
done
stop_peers
# Restart the relay for any later cases.
ip netns exec ns_wan "$ZW_BIN" relay --listen 203.0.113.1:51878 \
    >>"$WORKDIR/relay.log" 2>&1 &
RELAY_PID=$!
PIDS+=("$RELAY_PID")
sleep 0.5
[[ "$relay_death_ok" -eq 1 ]] \
    || { echo "FAIL: did not switch to direct after relay death + UDP unblock" >&2; dump_peer_logs; exit 1; }
echo "PASS: Hostile: relay killed mid-session"

# Case 14: Clock skew on peer B (libfaketime, wall clock only).
# +90s is inside the 120s HS_INIT future-skew tolerance (and ±300s cert
# allowance) and must connect. +10m is outside both and must fail closed;
# afterwards a correctly-clocked restart must connect again (no permanent
# lockout from a poisoned timestamp floor). Without libfaketime this cannot
# be simulated from netns (time namespaces do not offset CLOCK_REALTIME),
# so SKIP rather than fake it.
echo "=== Case: Hostile: clock skew on peer B ==="
if command -v faketime >/dev/null 2>&1; then
    configure_nat ns_nat_a cone
    configure_nat ns_nat_b cone
    write_peer_configs ""
    # Phase 1: +90s skew, inside tolerance.
    ip netns exec ns_peer_a env ZW_STUN_SERVERS=203.0.113.1:3478 \
        "$ZW_BIN" up --config "$WORKDIR/peer_a/node.toml" >"$WORKDIR/peer_a.log" 2>&1 &
    PID_A=$!
    PIDS+=("$PID_A")
    ip netns exec ns_peer_b env ZW_STUN_SERVERS=203.0.113.1:3478 DONT_FAKE_MONOTONIC=1 \
        faketime '+90s' "$ZW_BIN" up --config "$WORKDIR/peer_b/node.toml" \
        >"$WORKDIR/peer_b.log" 2>&1 &
    PID_B=$!
    PIDS+=("$PID_B")
    wait_for_ping 20 || { echo "FAIL: +90s clock skew (inside 120s tolerance) did not connect" >&2; dump_peer_logs; stop_peers; exit 1; }
    echo "clock skew +90s: connected as expected"
    stop_peers
    # Phase 2: +10m skew, outside tolerance: must fail closed.
    ip netns exec ns_peer_a env ZW_STUN_SERVERS=203.0.113.1:3478 \
        "$ZW_BIN" up --config "$WORKDIR/peer_a/node.toml" >"$WORKDIR/peer_a.log" 2>&1 &
    PID_A=$!
    PIDS+=("$PID_A")
    ip netns exec ns_peer_b env ZW_STUN_SERVERS=203.0.113.1:3478 DONT_FAKE_MONOTONIC=1 \
        faketime '+10m' "$ZW_BIN" up --config "$WORKDIR/peer_b/node.toml" \
        >"$WORKDIR/peer_b.log" 2>&1 &
    PID_B=$!
    PIDS+=("$PID_B")
    if wait_for_ping 12; then
        echo "FAIL: +10m clock skew connected despite 120s future-skew bound" >&2
        dump_peer_logs
        stop_peers
        exit 1
    fi
    echo "clock skew +10m: rejected as expected"
    stop_peers
    # Phase 3: correct clock again: no permanent lockout.
    start_peers
    wait_for_ping 20 || { echo "FAIL: no recovery after clock skew removed (timestamp floor poisoned?)" >&2; dump_peer_logs; stop_peers; exit 1; }
    stop_peers
    echo "PASS: Hostile: clock skew on peer B"
else
    echo "SKIP: libfaketime not available on this runner; clock skew case skipped"
fi

# Case 15: Zero-Server Auto Peer-Relay (Symmetric <-> Symmetric via 3rd WAN Peer, NO WS RELAY).
# peer_a and peer_b sit behind Symmetric NATs with NO relay_url and NO manual relay_peer.
# peer_r runs in ns_wan with peer_relay = true and publishes can_relay via Nostr discovery.
# peer_a must automatically discover peer_r, handshake with peer_b over authenticated 0x06
# PeerRelay, and pass L3 ICMP ping without any WebSocket relay server.
echo "=== Case: Zero-Server Auto Peer-Relay (Symmetric <-> Symmetric via 3rd Peer, NO WS RELAY) ==="
configure_nat ns_nat_a symmetric
configure_nat ns_nat_b symmetric
mkdir -p "$WORKDIR/peer_r" "$WORKDIR/peer_a" "$WORKDIR/peer_b"
rm -f "$WORKDIR/peer_r/node.toml" "$WORKDIR/peer_a/node.toml" "$WORKDIR/peer_b/node.toml"
"$ZW_BIN" init --config "$WORKDIR/peer_r/node.toml" --force >/dev/null
AUTO_SECRET="$(grep '^network_secret' "$WORKDIR/peer_r/node.toml" | cut -d'"' -f2)"
"$ZW_BIN" init --config "$WORKDIR/peer_a/node.toml" --network-secret "$AUTO_SECRET" --force >/dev/null
"$ZW_BIN" init --config "$WORKDIR/peer_b/node.toml" --network-secret "$AUTO_SECRET" --force >/dev/null
ID_R="$("$ZW_BIN" id --config "$WORKDIR/peer_r/node.toml" | awk '/^node_id:/ {print $2}')"
ID_A="$("$ZW_BIN" id --config "$WORKDIR/peer_a/node.toml" | awk '/^node_id:/ {print $2}')"
ID_B="$("$ZW_BIN" id --config "$WORKDIR/peer_b/node.toml" | awk '/^node_id:/ {print $2}')"
IP_A="$("$ZW_BIN" id --config "$WORKDIR/peer_a/node.toml" | awk '/^ipv4:/ {print $2}')"
IP_B="$("$ZW_BIN" id --config "$WORKDIR/peer_b/node.toml" | awk '/^ipv4:/ {print $2}')"
for f in "$WORKDIR/peer_r/node.toml" "$WORKDIR/peer_a/node.toml" "$WORKDIR/peer_b/node.toml"; do
    sed -i 's/dht = true/dht = false/' "$f"
    sed -i 's|nostr_relays = .*|nostr_relays = ["ws://203.0.113.1:8080"]|' "$f"
done
sed -i 's/dht = false/dht = false\nenable_peer_relay = true/' "$WORKDIR/peer_r/node.toml"
"$ZW_BIN" add "$ID_R" --name peer-r --config "$WORKDIR/peer_a/node.toml" >/dev/null
"$ZW_BIN" add "$ID_B" --name peer-b --config "$WORKDIR/peer_a/node.toml" >/dev/null
"$ZW_BIN" add "$ID_R" --name peer-r --config "$WORKDIR/peer_b/node.toml" >/dev/null
"$ZW_BIN" add "$ID_A" --name peer-a --config "$WORKDIR/peer_b/node.toml" >/dev/null
"$ZW_BIN" add "$ID_A" --name peer-a --config "$WORKDIR/peer_r/node.toml" >/dev/null
"$ZW_BIN" add "$ID_B" --name peer-b --config "$WORKDIR/peer_r/node.toml" >/dev/null

ip netns exec ns_wan env ZW_STUN_SERVERS=203.0.113.1:3478 \
    "$ZW_BIN" up --config "$WORKDIR/peer_r/node.toml" >"$WORKDIR/peer_r.log" 2>&1 &
PID_R=$!
PIDS+=("$PID_R")
sleep 0.5
start_peers
if wait_for_ping 30; then
    "$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" || true
    echo "PASS: Zero-Server Auto Peer-Relay (Symmetric <-> Symmetric via 3rd Peer, NO WS RELAY)"
else
    echo "FAIL: Zero-Server Auto Peer-Relay did not establish connectivity" >&2
    dump_peer_logs
    if [[ -f "$WORKDIR/peer_r.log" ]]; then
        echo "--- peer_r.log (tail -n 20) ---" >&2
        tail -n 20 "$WORKDIR/peer_r.log" >&2 || true
    fi
    stop_peers
    kill "$PID_R" 2>/dev/null || true
    wait "$PID_R" 2>/dev/null || true
    exit 1
fi
stop_peers
kill "$PID_R" 2>/dev/null || true
wait "$PID_R" 2>/dev/null || true

# ---------------------------------------------------------------------------
# Feature verification layer: Split-DNS, multi-relay failover, and Exit Node.
# ---------------------------------------------------------------------------

# Case 16: Built-in Split-DNS (*.zw.internal).
# Verify peer-b.zw.internal resolves to IP_B (NOERROR) and example.com returns REFUSED (5).
echo "=== Case 16: Built-in Split-DNS (*.zw.internal) ==="
configure_nat ns_nat_a cone
configure_nat ns_nat_b cone
write_peer_configs ""
sed -i 's/^\[interface\]/[interface]\ndns = true/' "$WORKDIR/peer_a/node.toml"
sed -i 's/^\[interface\]/[interface]\ndns = true/' "$WORKDIR/peer_b/node.toml"
start_peers
wait_for_ping 20 || { echo "FAIL: Case 16 direct ping failed" >&2; dump_peer_logs; stop_peers; exit 1; }

dns_ok=0
for _ in $(seq 1 10); do
    if ip netns exec ns_peer_a python3 - "$IP_A" "$IP_B" <<'PY'
import socket, struct, sys

dns_ip, expected_ip_b = sys.argv[1], sys.argv[2]

def build_query(qid, name):
    hdr = struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\x00"
    return hdr + qname + struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN

def query(qid, name):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2.0)
    try:
        sock.sendto(build_query(qid, name), (dns_ip, 53))
        data, _ = sock.recvfrom(1500)
        return data
    finally:
        sock.close()

resp1 = query(0x1234, "peer-b.zw.internal")
rid1, flags1, _qd1, an1, _ns1, _ar1 = struct.unpack("!HHHHHH", resp1[:12])
rcode1 = flags1 & 0x000F
assert rid1 == 0x1234, f"unexpected tx id: {rid1:#x}"
assert rcode1 == 0, f"expected NOERROR (0) for peer-b.zw.internal, got {rcode1}"
assert an1 == 1, f"expected 1 answer for peer-b.zw.internal, got {an1}"
returned_ip = socket.inet_ntoa(resp1[-4:])
assert returned_ip == expected_ip_b, f"expected {expected_ip_b}, got {returned_ip}"

resp2 = query(0x5678, "example.com")
rid2, flags2, _qd2, an2, _ns2, _ar2 = struct.unpack("!HHHHHH", resp2[:12])
rcode2 = flags2 & 0x000F
assert rid2 == 0x5678, f"unexpected tx id: {rid2:#x}"
assert rcode2 == 5, f"expected REFUSED (5) for example.com, got {rcode2}"
assert an2 == 0, f"expected 0 answers for example.com, got {an2}"
print(f"Split-DNS verified: peer-b.zw.internal -> {returned_ip} (NOERROR), example.com -> REFUSED")
PY
    then
        dns_ok=1
        break
    fi
    sleep 1
done
stop_peers
[[ "$dns_ok" -eq 1 ]] || { echo "FAIL: Case 16 Split-DNS check failed" >&2; dump_peer_logs; exit 1; }
echo "PASS: Case 16: Built-in Split-DNS (*.zw.internal)"

# Case 17: Multi-Relay Failover under 100% UDP Block.
# Start a second relay on :51879, verify traffic uses :51878, kill -9 :51878,
# and verify automatic failover recovers 0% loss ping through :51879.
echo "=== Case 17: Multi-Relay Failover under 100% UDP Block ==="
configure_nat ns_nat_a cone
configure_nat ns_nat_b cone
ip netns exec ns_nat_a iptables -A FORWARD -p udp -j DROP
ip netns exec ns_wan "$ZW_BIN" relay --listen 203.0.113.1:51879 \
    >"$WORKDIR/relay2.log" 2>&1 &
RELAY2_PID=$!
PIDS+=("$RELAY2_PID")
sleep 0.5

write_peer_configs ""
for f in "$WORKDIR/peer_a/node.toml" "$WORKDIR/peer_b/node.toml"; do
    sed -i 's|dht = false|dht = false\nrelay_urls = ["ws://203.0.113.1:51878", "ws://203.0.113.1:51879"]|' "$f"
done
start_peers

wait_for_ping 20 || { echo "FAIL: Case 17 initial ping via Relay #1 failed" >&2; dump_peer_logs; stop_peers; exit 1; }
status_r1="$("$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" 2>&1 || true)"
echo "$status_r1"
echo "$status_r1" | grep -q "relayed" \
    || { echo "FAIL: Case 17 expected relayed path via Relay #1" >&2; dump_peer_logs; stop_peers; exit 1; }
echo "$status_r1" | grep -q "51878" \
    || { echo "FAIL: Case 17 expected Relay #1 (:51878) active before kill" >&2; dump_peer_logs; stop_peers; exit 1; }

kill -9 "$RELAY_PID" 2>/dev/null || true
wait "$RELAY_PID" 2>/dev/null || true
failover_ok=0
for _ in $(seq 1 30); do
    if ip netns exec ns_peer_a ping -c 2 -W 1 "$IP_B" >/dev/null 2>&1 \
        && "$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" 2>/dev/null | grep -q "51879"; then
        failover_ok=1
        break
    fi
    sleep 1
done
status_r2="$("$ZW_BIN" status --config "$WORKDIR/peer_a/node.toml" 2>&1 || true)"
echo "$status_r2"
stop_peers
kill "$RELAY2_PID" 2>/dev/null || true
wait "$RELAY2_PID" 2>/dev/null || true
# Restart Relay #1 for consistent cleanup state.
ip netns exec ns_wan "$ZW_BIN" relay --listen 203.0.113.1:51878 \
    >>"$WORKDIR/relay.log" 2>&1 &
RELAY_PID=$!
PIDS+=("$RELAY_PID")
sleep 0.5
[[ "$failover_ok" -eq 1 ]] \
    || { echo "FAIL: Case 17 did not fail over to Relay #2 (:51879) within 30s" >&2; dump_peer_logs; exit 1; }
echo "PASS: Case 17: Multi-Relay Failover under 100% UDP Block"

# Case 18: Real Linux Exit Node (--advertise-exit-node / --exit-node) + Anti-Pivot + SIGINT Clean Teardown.
# Topology: ns_client (10.77.0.2/24) <-> ns_exit (10.77.0.1/24 | 203.0.113.2/30 | dummy_lan 192.168.50.10/24)
#                                        <-> ns_inet (203.0.113.1/30, lo 93.184.216.34/32)
echo "=== Case 18: Real Linux Exit Node + Anti-Pivot + SIGINT Clean Teardown ==="
for ns in ns_client ns_exit ns_inet; do
    ip netns del "$ns" 2>/dev/null || true
    ip netns add "$ns"
    ip netns exec "$ns" ip link set lo up
done

# ns_client <-> ns_exit
ip link add veth_cli type veth peer name veth_exit_cli
ip link set veth_cli netns ns_client
ip link set veth_exit_cli netns ns_exit
ip netns exec ns_client ip addr add 10.77.0.2/24 dev veth_cli
ip netns exec ns_client ip link set veth_cli up
ip netns exec ns_client ip route add default via 10.77.0.1
ip netns exec ns_exit ip addr add 10.77.0.1/24 dev veth_exit_cli
ip netns exec ns_exit ip link set veth_exit_cli up

# ns_exit <-> ns_inet (simulated public internet destination 93.184.216.34/32)
ip link add veth_exit_inet type veth peer name veth_inet
ip link set veth_exit_inet netns ns_exit
ip link set veth_inet netns ns_inet
ip netns exec ns_exit ip addr add 203.0.113.2/30 dev veth_exit_inet
ip netns exec ns_exit ip link set veth_exit_inet up
ip netns exec ns_exit ip route add default via 203.0.113.1
ip netns exec ns_inet ip addr add 203.0.113.1/30 dev veth_inet
ip netns exec ns_inet ip link set veth_inet up
ip netns exec ns_inet ip addr add 93.184.216.34/32 dev lo

# Private LAN IP on ns_exit (must be blocked by anti-pivot guard from ns_client)
ip netns exec ns_exit ip link add dummy_lan type dummy
ip netns exec ns_exit ip addr add 192.168.50.10/24 dev dummy_lan
ip netns exec ns_exit ip link set dummy_lan up

mkdir -p "$WORKDIR/exit_client" "$WORKDIR/exit_gw"
rm -f "$WORKDIR/exit_client/node.toml" "$WORKDIR/exit_gw/node.toml"
"$ZW_BIN" init --config "$WORKDIR/exit_gw/node.toml" --force >/dev/null
EXIT_SECRET="$(grep '^network_secret' "$WORKDIR/exit_gw/node.toml" | cut -d'"' -f2)"
"$ZW_BIN" init --config "$WORKDIR/exit_client/node.toml" --network-secret "$EXIT_SECRET" --force >/dev/null
for f in "$WORKDIR/exit_gw/node.toml" "$WORKDIR/exit_client/node.toml"; do
    sed -i 's/dht = true/dht = false/' "$f"
    sed -i 's|nostr_relays = .*|nostr_relays = []|' "$f"
done
# Bind exit_gw to the static endpoint port configured on ns_client.
if grep -q '^listen_port' "$WORKDIR/exit_gw/node.toml"; then
    sed -i 's/^listen_port.*/listen_port = 51877/' "$WORKDIR/exit_gw/node.toml"
else
    sed -i 's/^\[interface\]/[interface]\nlisten_port = 51877/' "$WORKDIR/exit_gw/node.toml"
fi

EXIT_GW_ID="$("$ZW_BIN" id --config "$WORKDIR/exit_gw/node.toml" | awk '/^node_id:/ {print $2}')"
EXIT_GW_IP="$("$ZW_BIN" id --config "$WORKDIR/exit_gw/node.toml" | awk '/^ipv4:/ {print $2}')"
EXIT_CLI_ID="$("$ZW_BIN" id --config "$WORKDIR/exit_client/node.toml" | awk '/^node_id:/ {print $2}')"
"$ZW_BIN" add "$EXIT_GW_ID" --name exit-gw --endpoint 10.77.0.1:51877 --config "$WORKDIR/exit_client/node.toml" >/dev/null
"$ZW_BIN" add "$EXIT_CLI_ID" --name exit-cli --config "$WORKDIR/exit_gw/node.toml" >/dev/null

ip netns exec ns_exit "$ZW_BIN" up --config "$WORKDIR/exit_gw/node.toml" --advertise-exit-node \
    >"$WORKDIR/exit_gw.log" 2>&1 &
EXIT_GW_PID=$!
PIDS+=("$EXIT_GW_PID")
sleep 0.5

ip netns exec ns_client "$ZW_BIN" up --config "$WORKDIR/exit_client/node.toml" --exit-node exit-gw \
    >"$WORKDIR/exit_client.log" 2>&1 &
EXIT_CLI_PID=$!
PIDS+=("$EXIT_CLI_PID")

dump_exit_logs() {
    for label in exit_gw exit_client; do
        if [[ -f "$WORKDIR/${label}.log" ]]; then
            echo "--- ${label}.log (tail -n 30) ---" >&2
            tail -n 30 "$WORKDIR/${label}.log" >&2 || true
        fi
    done
    echo "--- ns_client ip rule ---" >&2
    ip netns exec ns_client ip rule list >&2 || true
    echo "--- ns_exit nat POSTROUTING ---" >&2
    ip netns exec ns_exit iptables -t nat -S POSTROUTING >&2 || true
}

# Wait for the deferred exit-node client policy rule (table 51877) installed after handshake.
exit_rule_ok=0
for _ in $(seq 1 20); do
    if ip netns exec ns_client ip rule list | grep -q "51877"; then
        exit_rule_ok=1
        break
    fi
    sleep 1
done
[[ "$exit_rule_ok" -eq 1 ]] \
    || { echo "FAIL: Case 18 deferred exit-node rule (table 51877) was not installed on ns_client" >&2; dump_exit_logs; exit 1; }

# (a) Wait for public IPv4 ping through ns_exit (proves deferred enable_client, SO_MARK, suppress_prefixlength 0, MASQUERADE).
exit_pub_ok=0
for _ in $(seq 1 25); do
    if ip netns exec ns_client ping -c 1 -W 1 93.184.216.34 >/dev/null 2>&1; then
        exit_pub_ok=1
        break
    fi
    sleep 1
done
[[ "$exit_pub_ok" -eq 1 ]] \
    || { echo "FAIL: Case 18(a) ns_client could not ping public IP 93.184.216.34 via ns_exit" >&2; dump_exit_logs; exit 1; }
echo "Case 18(a) OK: ns_client -> 93.184.216.34 via exit node"

# (b) Mesh IP ping to ns_exit must still succeed.
ip netns exec ns_client ping -c 1 -W 2 "$EXIT_GW_IP" >/dev/null 2>&1 \
    || { echo "FAIL: Case 18(b) ns_client could not ping ns_exit mesh IP $EXIT_GW_IP" >&2; dump_exit_logs; exit 1; }
echo "Case 18(b) OK: ns_client -> $EXIT_GW_IP (mesh)"

# (c) Anti-pivot: private LAN IP 192.168.50.10 on ns_exit must be blocked.
if ip netns exec ns_client ping -c 2 -W 1 192.168.50.10 >/dev/null 2>&1; then
    echo "FAIL: Case 18(c) anti-pivot violated: ns_client reached private LAN 192.168.50.10" >&2
    dump_exit_logs
    exit 1
fi
echo "Case 18(c) OK: anti-pivot blocked 192.168.50.10"

# (d) SIGINT clean teardown: no leftover policy rules or MASQUERADE rules.
kill -INT "$EXIT_CLI_PID" 2>/dev/null || true
kill -INT "$EXIT_GW_PID" 2>/dev/null || true
wait "$EXIT_CLI_PID" 2>/dev/null || true
wait "$EXIT_GW_PID" 2>/dev/null || true

if ip netns exec ns_client ip rule list | grep -qE "51877|suppress_prefixlength"; then
    echo "FAIL: Case 18(d) leftover exit-node ip rule on ns_client after SIGINT" >&2
    ip netns exec ns_client ip rule list >&2 || true
    exit 1
fi
if ip netns exec ns_exit iptables -t nat -S POSTROUTING | grep -q "100.64.0.0/10"; then
    echo "FAIL: Case 18(d) leftover MASQUERADE rule on ns_exit after SIGINT" >&2
    ip netns exec ns_exit iptables -t nat -S POSTROUTING >&2 || true
    exit 1
fi
echo "Case 18(d) OK: SIGINT clean teardown removed policy rules and MASQUERADE"

for ns in ns_client ns_exit ns_inet; do
    ip netns del "$ns" 2>/dev/null || true
done
echo "PASS: Case 18: Real Linux Exit Node + Anti-Pivot + SIGINT Clean Teardown"

echo "All NAT matrix cases completed."
