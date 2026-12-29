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

Because this benchmark run was captured on macOS, Linux netns numbers against kernel WireGuard are **not** included here. Reproduce on any Linux host with `iproute2`, `iputils-ping`, `iperf3`, and (optionally) `wireguard-tools`:

```sh
cargo build --release -p zw-cli
sudo ZW_BIN=./target/release/zw bash scripts/bench_vs_wireguard.sh
```

The script measures `veth` baseline, userspace `zeroweft`, and (when `wg` is installed) kernel `WireGuard` for average `ping` RTT, `iperf3` TCP/UDP throughput, and RSS memory, printing a Markdown comparison table.

## 3-Environment Dogfooding Telemetry

Collect real-world NAT/discovery/RTT metrics without logging traffic payloads or keys:

```sh
# Run across 3 distinct networks (e.g., home broadband, mobile hotspot, office/cloud):
sudo zw up --event-log events.jsonl
zw stats --event-log events.jsonl
```

`zw stats` summarizes total events, handshake completions, stale/suspect path transitions, discovery success/failure rates, p95 handshake RTT, and max observed peer clock skew.
