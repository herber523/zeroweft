# Changelog

## v0.6.0 — 2027-01-02

Multi-core TX/RX data plane, Linux `UDP_SEGMENT` (UDP GSO), and blind-audit
hardening (**`433.3 Mbps` TCP** — `+60%` vs `v0.5.0`, **`2.38×`** vs `v0.4.1` —
and **`~401 Mbps` UDP goodput**, `76%` of kernel WireGuard, under 100%
`#![forbid(unsafe_code)]` with zero wire-format changes).

### Performance (Linux)
- **Dedicated concurrent TX fast-path task** (`tx_fast.rs`): runs
  `TUN read/GSO -> route -> encrypt -> UDP send` concurrently with UDP RX and
  control plane across CPU cores using shared `Arc<AtomicU64>` nonces, wait-free
  `tokio::sync::watch<Arc<TxFastTable>>` snapshots (rebuilt only on state
  changes), a 1024-entry slow-path fallback channel with batch draining and
  `slow_tx_drops` counter/warnings, TUN read error propagation via oneshot, and
  per-peer `fast_last_tx_ms` for NAT mapping recovery and keepalives.
- **Safe Linux `UDP_SEGMENT` (UDP GSO) coalescing**: uses `nix 0.32`
  `ControlMessage::UdpGsoSegments` to send uniform same-destination bursts in a
  single `sendmsg` syscall, automatically disabling GSO and falling back to
  `sendmmsg` on `EINVAL`/`EIO`/`EOPNOTSUPP`/`EMSGSIZE`/`ENOBUFS`.

### Measured Linux netns benchmark (Debian 12, 2 vCPU, MTU 1280)
- TCP throughput: **`433.3 Mbps`** (`+60%` vs `v0.5.0`'s `270.2 Mbps`, **`2.38×`** vs `v0.4.1`'s `182.0 Mbps`)
- UDP goodput: **`~401 Mbps`** (`1514.3 Mbps`, `73.5%` loss — `76%` of kernel WireGuard's `~526 Mbps`)
- Latency / memory: `0.62 ms` avg RTT, `8488 KB` (`~8.3 MB`) RSS

### Security & reliability hardening (Issue #47 + PR #46 review)
- Fail-closed `MAX_SESSION_MESSAGES = 2^32` nonce ceiling (SPEC §4) in both
  `SessionKeys` and `TxSessionHandle` (never wraps or reuses nonces).
- `SignedEpochKey` now derives `Zeroize` + `ZeroizeOnDrop` with redaction
  verified in `secret_redaction.rs`; compile-time `ZeroizeOnDrop` assertion on
  `ChaCha20Poly1305`.
- Reused the verified `SessionEngine` and `ReceiveOutcome` on dynamic
  `NodeCert` admission (eliminating double ML-KEM-768 encapsulation).
- Validated IPv4 `IHL >= 5` and IPv6 `>= 40` byte headers before Linux
  `GROTable` coalescing (`has_valid_l3_header` + unit test).
- Guarded `RealTun::try_read_packet` to strip `virtio_net_hdr` when offload is
  enabled and clamped/bounds-checked `AsyncTun` / `RealTun` batch slice lengths.
- Handled `EINTR` (`ErrorKind::Interrupted`) on UDP receive loops without
  terminating the tunnel, guarded `slow_tx_rx` / `maint_rx` against `None`
  busy-spinning, and logged errors across TUN write, `EndpointCache::save`,
  `relay.send`, IPC snapshot write, and partial `sendmmsg` paths.

## v0.5.0 — 2027-01-01

Linux data-path batching and offload release (**+48.5% TCP** and **+36% UDP
goodput** vs `v0.4.1`, keeping 100% `#![forbid(unsafe_code)]` and zero
wire-format changes).

### Performance (Linux)
- **32-packet TUN/UDP batch draining**: drains up to 32 packets per
  `tokio::select!` wakeup using `AsyncTun::try_read_packet` and reusable
  `tx_scratch` / `relay_scratch` buffers.
- **Safe Linux `IFF_VNET_HDR` GSO/GRO offload**: enables `tun-rs` `.offload(true)`
  with automatic non-offload fallback, splitting GSO super-packets via
  `recv_multiple`/`try_recv_multiple` and coalescing inbound bursts via
  `send_multiple` + `GROTable`.
- **Bypassed `net.core.{r,w}mem_max` clamping**: sets 4 MiB UDP buffers via
  safe `nix` `SO_RCVBUFFORCE` / `SO_SNDBUFFORCE` under `CAP_NET_ADMIN`, falling
  back gracefully to `SO_RCVBUF` / `SO_SNDBUF` on `EPERM`.
- **64-packet `sendmmsg` / `recvmmsg` UDP batch I/O**: flushes entire TUN GSO
  bursts in one `sendmmsg` syscall and drains UDP RX bursts via `recvmmsg`
  (`crates/zeroweft-net/src/tunnel/udp_batch.rs`).

### Diagnostics
- `zw up` startup line now prints `offload`, `rcvbuf`, and `sndbuf` sizes.

### Measured Linux netns impact (Debian 12, 2 vCPU, MTU 1280)
- TCP throughput: `182.0 Mbps` (`v0.4.1`) / `190.3 Mbps` (`v0.4.2`) → **`270.2 Mbps`** (+48.5%)
- UDP goodput: `~140 Mbps` (`v0.4.1`) → **`~191 Mbps`** (+36%)

## v0.4.2 — 2027-01-01

Performance, diagnostics, and CI reliability patch release.

### Performance
- **Data-path hot-loop optimizations**: raised UDP `SO_RCVBUF` / `SO_SNDBUF`
  to 4 MiB (best-effort), cached `socket_is_ipv6` to remove per-TX
  `local_addr()` (`getsockname`) syscalls, cached `ChaCha20Poly1305` cipher
  instances in `SessionKeys` with in-place detached encryption (keeping
  `ZeroizeOnDrop` and redacted `Debug`), and gated `sync_peer_indices`,
  `endpoint_cache.set()`, and `unix_now_nanos()` to actual state changes.

### Diagnostics & Benchmarks
- **`zw doctor` dual-stack STUN fix**: `classify_nat_heuristic` now groups
  STUN samples by address family so IPv6 + IPv4 responses no longer trigger
  false `[warn] Symmetric NAT` warnings.
- **`scripts/bench_vs_wireguard.sh`**: fixed Python 3.11 f-string syntax,
  `listen_port` injection under `[interface]`, and UDP receiver
  `lost_percent` reporting.

### CI & Packaging
- Restricted `test-macos` in CI to `workflow_dispatch` to avoid `push: main`
  queue collisions with `release.yml`.
- Removed stale `packaging/Formula/zeroweft.rb`.

## v0.4.1 — 2026-12-30

Security and audit-readiness release. Supersedes the unpublished v0.4.0 tag
(its release workflow was cancelled before publishing; do not use it).

### ⚠️ Upgrade note — whole network together

Enrollment claims are now signed (`ZWCLAIM2`) and the old unsigned
`ZWCLAIM1` format is rejected outright. Upgrade **all nodes in a network
together**; in-flight enrollments must be re-issued with a fresh invite.

### Security fixes (external review, issue #31)

- **Epoch key rotation is now real**: `zw epoch rotate` replaces the
  network secret itself (previously the epoch key was derived from the
  secret, so a revoked member could derive any epoch and keep reading
  discovery announcements). The new key is distributed in an admin-signed
  bundle via file (`zw epoch apply`) or `ZWEPOCH1` gossip to non-revoked
  members only. Revoking a member now prompts rotation. Note: revocation
  alone does not revoke announcement visibility — rotate to cut it off.
  Discovery switches to the new key on restart.
- **Signed enrollment claims** (`ZWCLAIM2`): claimant Ed25519 signature +
  timestamp, per-sender rate limiting before signature verification,
  unsigned legacy claims rejected.
- **Blocklist staleness fail-closed**: `discovery.max_blocklist_age_secs`
  (default 7 days, 0 disables). Nodes with a stale blocklist refuse new
  handshakes instead of indefinitely trusting revoked members.
- **NodeCert validity cap**: 90 days, enforced on sign and verify.
- **Admin key modes**: default small-network mode (admin = node identity)
  is now explicitly labeled; `zw init --separate-admin-key` creates an
  independent offline admin key. `zw doctor` warns when the admin key
  lives on a tunnel node, when ACL rules are empty (allow-all), and when
  the blocklist is stale. Note the trade-off: with a separate offline
  admin key, the blocklist must be re-signed at least every
  `max_blocklist_age_secs` (default 7 days) or the network refuses new
  handshakes.
- Replay window enlarged 64 → 1024 packets.
- Dynamic-admission IPv4 collision checks (local and peer–peer).
- ACL grammar, defaults (empty rules = allow-all; first `allow:` switches
  to whitelist mode), rekey interval/counter limits, and NodeCert format
  documented in SPEC.md. Homepage claims corrected to match behavior.
- Audit-ignore expiry check script for the temporarily ignored
  curve25519-dalek advisory (CI wiring pending maintainer workflow edit).

### Audit readiness

- THREAT_MODEL.md synced with the current spec (replay window, signed
  claims, staleness, admin modes, epoch rotation, ACL default).
- Redacted `Debug` for discovery config, zeroize on drop, cargo-deny
  policy, Python test-vector verifier, fuzz targets (workflow wiring for
  cargo-deny/verifier/nightly fuzz pending maintainer edit).

### Internal

- Duplicated patterns consolidated into shared helpers (TOML string
  escaping, short peer IDs, time/hex/random utilities, private-file
  writing, config loading), with a Windows-path TOML round-trip regression
  test.
