# Benchmarks

All numbers below are **actually measured** release-mode results — no synthetic or estimated figures.

## Environment

- **CPU:** Apple M1
- **OS:** macOS 13.6 (`arm64`)
- **Rust:** `rustc 1.101.0 (4fe83d837 2026-12-22)`
- **Date:** 2026-12-29

## Core Cryptographic Microbenchmarks

Reproduce with:

```sh
cargo run --release -p zeroweft-core --example bench
```

| Benchmark | Iterations | Latency | Throughput / Rate | Notes |
| --- | ---: | ---: | ---: | --- |
| `handshake_full_pq` | 300 | 497.5 µs mean / 882.1 µs p95 | 2,010 hs/s | Full Wire v2 `X25519 + ML-KEM-768 + Ed25519` (initiator + responder) |
| `aead_1280B_enc_dec` | 50,000 | — | 1,634.1 Mbps (159.6 kpps) | Single-core `ChaCha20Poly1305` encrypt + decrypt, 1280 B MTU payload |
| `peer_relay_mac_1280` | 200,000 | 3,326.1 ns/op | 0.30 Mpps | Authenticated `0x06 PeerRelay` 16 B BLAKE3 MAC compute + constant-time verify |
| `announce_aead_227B` | 100,000 | 1,481.2 ns/op | — | Worst-case 227 B `PeerAnnouncement` `ChaCha20Poly1305` seal + open |
| `roster_v2_verify` | 5,000 | 36.9 µs/op | — | `RosterPage` v2 (`type = 3`, 422 B) decode + Ed25519 verify |

## Linux `zeroweft` vs kernel `WireGuard`

Measured on `zeroweft-test-vm` (Debian 12, kernel `6.1.0-59-cloud-amd64`, 2 vCPU, MTU 1280, `wireguard-tools 1.0.20210914`, `iperf 3.12`):

| Implementation | Avg RTT | TCP Throughput | UDP Throughput (loss / ~goodput) | RSS |
| --- | ---: | ---: | ---: | ---: |
| `veth baseline` | 0.06 ms | 33814.9 Mbps | 2504.7 Mbps (0.2% loss) | n/a |
| `zeroweft v0.4.1` | 0.46 ms | 182.0 Mbps | 1100.5 Mbps (87.3% loss, ~140 Mbps goodput) | 4760 KB |
| `zeroweft v0.4.2` | 0.51 ms | 190.3 Mbps (+4.6%) | 1636.8 Mbps (91.6% loss, ~138 Mbps goodput) | 4848 KB |
| `WireGuard (kernel)` | 0.27 ms | 1758.0 Mbps | 607.7 Mbps (7.9% loss, ~560 Mbps goodput) | kernel |

> **Analysis:** In `v0.4.2`, removing per-TX `local_addr()` syscalls, caching `ChaCha20Poly1305` ciphers with in-place detached encryption, raising UDP `SO_RCVBUF`/`SO_SNDBUF` to 4 MiB, and gating `sync_peer_indices` / `endpoint_cache.set()` / `unix_now_nanos()` yielded only **+4.6% TCP** (`182.0 -> 190.3 Mbps`) and did not reduce UDP burst loss (`87.3% -> 91.6%`). This confirms the real ceiling (~15k–20k pkt/s at MTU 1280) is **unbatched 1-packet-per-iteration `tokio::select!` TUN/UDP I/O** — not crypto or socket buffer size. The next meaningful performance step requires TUN/UDP batching (`recvmmsg`/`sendmmsg`, GSO/GRO, or dedicated TX/RX tasks).

Reproduce on any Linux host with `iproute2`, `iputils-ping`, `iperf3`, and (optionally) `wireguard-tools`:

```sh
cargo build --release -p zw-cli
sudo ZW_BIN=./target/release/zw bash scripts/bench_vs_wireguard.sh
```

## Live Mobile CGNAT Dogfooding

Tested Mac (`zw 0.4.1`, Taiwan mobile hotspot CGNAT `42.79.123.145`) ↔ GCP VM (`zeroweft-test-vm`, `asia-east1-b`, `35.194.131.73:51820`) using pure Mainline DHT + Nostr discovery with **no hardcoded endpoint**:

- **Path:** Established `direct ⇄` on first attempt (`42.79.123.145:24671` observed on VM, remapped from local port `57044`)
- **Latency / loss (5/5 pings):** `0.0%` packet loss, RTT `25.4 / 30.0 / 34.8 ms` (min / avg / max, stddev `3.8 ms`)
- **Nostr relays:** `relay.damus.io` returned HTTP `503`; `nos.lol` (`1198 ms`) and `primal.net` (`1012 ms`) succeeded

## 3-Environment Dogfooding Telemetry

Collect real-world NAT/discovery/RTT metrics without logging traffic payloads or keys:

```sh
# Run across 3 distinct networks (e.g., home broadband, mobile hotspot, office/cloud):
sudo zw up --event-log events.jsonl
zw stats --event-log events.jsonl
```

`zw stats` summarizes total events, handshake completions, stale/suspect path transitions, discovery success/failure rates, p95 handshake RTT, and max observed peer clock skew.
