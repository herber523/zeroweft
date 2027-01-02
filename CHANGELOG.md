# Changelog

## v0.9.2 — 2027-01-02

Out-of-the-box blind-relay enrollment and multi-relay failover with
admin-signed, AEAD-encrypted `ZWRL1` relay discovery over Mainline DHT and
Nostr ([#59](https://github.com/herber523/zeroweft/pull/59),
[#60](https://github.com/herber523/zeroweft/pull/60),
[#62](https://github.com/herber523/zeroweft/pull/62)).

### Features
- **Blind-relay URL trailer in `zw://e/` enrollment invites** ([#59](https://github.com/herber523/zeroweft/pull/59)):
  - `zw invite --enroll` / `zw party` embed the admin's `[discovery] relay_url`;
    `zw join` and Android persist it so phones behind CGNAT get blind-relay
    fallback out of the box without manual config.
  - `fuzz_enroll_uri` now calls `zeroweft_core::decode_enroll_uri` directly.
- **Multi-relay failover & admin-signed `ZWRL1` relay discovery** ([#60](https://github.com/herber523/zeroweft/pull/60)):
  - Backwards-compatible `[discovery] relay_urls` round-robin failover merged
    with legacy `relay_url` (deduplicated, capped at `MAX_RELAY_URLS = 4`).
  - Admin-signed, AEAD-encrypted (`ChaCha20Poly1305`, `Zeroizing` key) `ZWRL1`
    relay list broadcast over both Mainline DHT (BEP-44 salt `b"zwrl1"`) and
    Nostr (kind-30078 NIP-33 replaceable event with deterministic secp256k1
    author key).
  - Supports `count = 0` relay retirement, 60s disconnect-triggered lookup
    cooldown, strict URL host validation, and atomic `0600` `RelayListCache`
    (`relay_list.json`) persistence for anti-rollback across restarts on both
    desktop and Android.

### Security & Hardening
- **`ZWRL1` relay-discovery hardening** ([#62](https://github.com/herber523/zeroweft/pull/62)):
  - Wired `network_secret` into the Android JNI engine so mobile clients
    actually decrypt and apply discovered `ZWRL1` updates.
  - Added offline admin publishing via `zw relay publish --admin-key`
    (`--retire` for intentional `count = 0`, `--seq` for explicit sequence
    numbers, best-effort pre-publish discovery lookup when `--seq` is omitted,
    `Zeroizing` key buffers, and 1024-byte bounded stdin read) and stopped
    `zw up` from auto-publishing empty relay lists.
  - Added a 10s per-attempt blind-relay connect timeout so blackholed relays
    fail over promptly.
  - Scoped `RelayListCache` by BLAKE3 `(admin_pubkey, network_secret)` and
    hardened atomic writes with PID + counter temp filenames created with
    `create_new` and Unix mode `0600`.
  - Enforced a `+300s` future `issued_at` ceiling (`open_relay_list_at`),
    checked `i64::try_from(seq)` for DHT BEP-44, and prevented fresh admins
    from publishing `seq = 1` before an initial discovery lookup.
  - Made DHT and Nostr `publish_relay_list` fail loudly on errors, timeouts,
    and NIP-01 rejections, with `last_relay_list_publish` updated only on
    success and a 60s retry backoff on transient failure.

## v0.9.1 — 2027-01-02

Automated Android `arm64-v8a` APK builds in CI and GitHub Releases
([#57](https://github.com/herber523/zeroweft/pull/57)).

### CI & Release Automation
- Added reusable `scripts/build_android_apk.sh` cross-compiling `android/jni`
  for `aarch64-linux-android`, packaging and zipaligning `android/app`, signing
  with optional `ANDROID_KEYSTORE_BASE64` (or an ephemeral debug keystore), and
  verifying with `apksigner`.
- Updated `.github/workflows/release.yml` to automatically build, attach,
  checksum (`SHA256SUMS.txt`), and Cosign-sign `zw-v0.9.1-android-arm64.apk` on
  every GitHub Release.
- Added `Build Android APK (arm64-v8a)` + `android/jni` clippy job to
  `.github/workflows/ci.yml`, and removed unused `unsafe fn FdTun::from_raw_fd`.

## v0.9.0 — 2027-01-02

Embeddable core groundwork and Android Client Preview (`android/jni` +
`android/app`), keeping all four core workspace crates **100%
`#![forbid(unsafe_code)]`** with FFI cleanly isolated at the `android/jni`
boundary.

### Features
- **Embeddable Core Groundwork** ([#55](https://github.com/herber523/zeroweft/pull/55)):
  - Moved the `zw://e/` enrollment URI codec into `zeroweft-core::enroll` for
    shared reuse across CLI and mobile clients.
  - Added `Tunnel::status_handle()` to expose live embedded telemetry snapshots
    without requiring a Unix domain IPC socket.
  - Preserved `100% #![forbid(unsafe_code)]` across all four core workspace
    crates (`zeroweft-core`, `zeroweft-net`, `zeroweft-tun`, `zw-cli`).
- **Android Client Preview (`android/jni` + `android/app`)** ([#55](https://github.com/herber523/zeroweft/pull/55)):
  - Added JNI embedded engine (`android/jni`) with `FdTun` isolated at the FFI
    boundary (`catch_unwind` and `OwnedFd` safety).
  - Encrypted local state with Android Keystore AES-GCM atomic wrapping.
  - Added `VpnService` with `addDisallowedApplication` self-bypass and Android
    14 `specialUse` Foreground Service declaration.
  - Added live mesh view with 60s traffic sparkline and QR / deep-link
    enrollment requiring explicit user confirmation.
  - *Preview status:* verified on tinydroid; real-device NAT/Doze testing and
    automated APK release packaging are upcoming.

## v0.8.0 — 2027-01-02

Built-in Split-DNS (`*.zw.internal`) and opt-in IPv4 Exit Node (client + Linux
NAT gateway), maintaining **`#![forbid(unsafe_code)]`** across all four crates,
**zero new external crates**, and **zero wire-format changes**.

### Features
- **Built-in Split-DNS (`*.zw.internal`)** ([#52](https://github.com/herber523/zeroweft/pull/52)):
  - Zero-dependency pure safe Rust RFC 1035 `A`/`AAAA` responder serving
    `<peer>.zw.internal` from a wait-free `tokio::sync::watch<Arc<DnsTable>>`
    snapshot kept live with `PeerTable` (roster updates, dynamic admission, and
    revocation) with deterministic collision handling.
  - Safe OS integration hooks with teardown: macOS `/etc/resolver/zw.internal`
    (refusing symlinks and unmanaged files via managed-header checks) and Linux
    `resolvectl` split-DNS routing (Windows falls back to `zw hosts`).
  - `[interface]` `dns` (default `true`) and `dns_listen` overrides, plus
    `zw doctor` warning when `dns_listen` binds a LAN-exposed IP.
- **Opt-in Exit Node (`zw up --advertise-exit-node` / `--exit-node <peer>`)** ([#53](https://github.com/herber523/zeroweft/pull/53)):
  - Client routing & Linux NAT gateway strictly gated by explicit local opt-in;
    Remote Roster v2 gossip continues to reject default and split-default
    prefixes (`prefix_len < 2`, including `0.0.0.0/0`, `0.0.0.0/1`,
    `128.0.0.0/1`, `::/0`, `::/1`, `8000::/1`).
  - Linux client: `SO_MARK` (`0x5A570`) + WireGuard-style
    `table main suppress_prefixlength 0` (priority `32764`) +
    `not fwmark 0x5a570 table 51877` (priority `32765`), startup-resolved `/32`
    host pins for exit endpoint and relay/Nostr hosts, and fail-closed startup
    if `SO_MARK`, gateway lookup, or route setup fails.
  - macOS client: requires a static exit endpoint IP before installing
    `0.0.0.0/1` + `128.0.0.0/1` split default routes and `/32` endpoint/relay
    pins via the original gateway.
  - Linux exit server: `iptables -t nat` `MASQUERADE` rule and
    `net.ipv4.ip_forward=1` (restored on cleanup/drop only when previously `0`),
    with fail-closed rollback on failure.
  - Bidirectional anti-pivot protection in `allow_inbound_packet`: exit servers
    accept only their own mesh IP(s) or strictly public IPv4 (blocking RFC1918
    LAN, loopback, cloud metadata `169.254.169.254`, other peers' CGNAT IPs, and
    public IPv6); exit clients accept exit-peer return traffic only when
    destined for their own mesh IP(s). IPv4-only scope documented in `README.md`,
    `SPEC.md` §11, and `THREAT_MODEL.md`.

### Security & Compatibility
- 100% `#![forbid(unsafe_code)]` across all four workspace crates.
- Zero new external crates and zero wire-format changes.
- End-to-end `MockTun` exit-node test (`tests/exit_node.rs`) and full Split-DNS
  unit test coverage.

## v0.7.0 — 2027-01-02

1 Gbps milestone in 100% safe Rust: Linux TUN GRO reusable buffer pool, pure
`recvmmsg`, and dedicated concurrent RX fast path (**`1,003.9 Mbps` TCP** —
`5.52×` vs `v0.4.1`, `54.4%` of kernel WireGuard `1,845.8 Mbps` on the same
VM, **`0.34 ms` Avg RTT**, **`~8.4 MB` RSS**, under `#![forbid(unsafe_code)]`
with zero wire-format changes).

### Performance (Linux)
- **Linux TUN GRO 64 KiB reusable buffer pool** (`TUN_GRO_BUF_CAP`): fixed
  `0%` GRO coalescing caused by `InsufficientCap`, cutting receiver `write()`
  syscalls by **`81.3%`** and lifting TCP throughput from **`433.3 → 658.5 Mbps`**.
- **Pure Linux `recvmmsg` + dedicated concurrent RX fast path (`rx_fast.rs`)**:
  - Replaced `socket.recv_from()` + `udp_batch.recv_batch()` with
    `socket.readable().await` + `udp_batch.recv_batch`, eliminating the 1:1
    `recvfrom` syscall so packet 0 lands in the same GRO batch.
  - Added symmetric `rx_fast.rs` task with wait-free
    `watch<Arc<RxFastTable>>` keyed by `receiver_index: u32`, shared
    `Arc<Mutex<ReplayWindow>>` (no double-accept across fast/slow paths),
    fail-closed in-place AEAD decryption directly into recycled
    `TUN_GRO_BUF_CAP` buffers, exact inbound source-IP + ACL enforcement, and
    atomic `fast_last_rx_ms` / `rx_bytes` / `rx_packets` tracking.
  - Hardened `slow_rx` fallback with zero-alloc `try_reserve()` and a
    128-slot control-packet reserve against spoofed `0x02` floods, plus clean
    `rx_fast` exit/error propagation and `recvmmsg` `Ok(0)` readiness clearing.
  - Lifted TCP throughput from **`658.5 → 1,003.9 Mbps`**.

### Measured Linux netns benchmark (Debian 12, 2 vCPU, MTU 1280)
- TCP throughput: **`1,003.9 Mbps`** (`54.4%` of kernel WireGuard's `1,845.8 Mbps`, **`5.52×`** vs `v0.4.1`'s `182.0 Mbps`)
- Avg RTT: **`0.34 ms`** (vs kernel WireGuard `0.20 ms`)
- UDP 1280 B goodput: **`~440 Mbps`** (`1,231.4 Mbps` @ `64.3%` loss — `79%` of kernel WireGuard's `~555 Mbps`)
- Small-packet UDP PPS: `64 B` → **`50,799 rx pps`** (`26.01 Mbps` goodput, `0.017 ms` jitter — `10×` lower than `v0.6.0`); `256 B` → **`49,161 rx pps`** (`100.68 Mbps` goodput, `0.028 ms` jitter)
- Relay-path TCP steady state (`zw relay` WebSocket): **`109.35 / 108.43 Mbps`**, zero `slow_tx_drops` warnings
- Startup RSS: **`8,412 KB`** (`~8.4 MB`)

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
