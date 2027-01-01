# Changelog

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
