# zeroweft

[![CI](https://github.com/herber523/zeroweft/actions/workflows/ci.yml/badge.svg)](https://github.com/herber523/zeroweft/actions/workflows/ci.yml)

Post-quantum L3 mesh VPN written in pure Rust (`zw` CLI) with no coordination server. Uses public STUN, Mainline DHT (BEP 44), Nostr relays (WSS/443), best-effort UPnP IGD, and an optional zero-knowledge blind relay for discovery and NAT traversal.

- Protocol & wire format: [SPEC.md](SPEC.md)
- Threat model & security policy: [SECURITY.md](SECURITY.md) | [THREAT_MODEL.md](THREAT_MODEL.md)
- Measured benchmarks & reproduction scripts: [BENCHMARKS.md](BENCHMARKS.md)

## Real-World Performance (v0.7.0 / v0.9.2)

Measured on Debian 12 (2 vCPU, MTU 1280, `iperf 3.12`) and live Taiwan mobile CGNAT ↔ GCP VM dogfooding — full methodology and caveats in [BENCHMARKS.md](BENCHMARKS.md):

- **Memory:** `~8.4 MB RSS` (`8,412 KB`, including concurrent TX/RX fast-paths, 64 KiB GRO buffer pool & `recvmmsg`/`sendmmsg` batch buffers)
- **Latency:** `0.34 ms` avg RTT vs `0.20 ms` kernel WireGuard (`+0.14 ms` userspace overhead)
- **Throughput:** **`1,003.9 Mbps` (~1 Gbps) TCP** (`zeroweft v0.7.0`, **`5.5×`** vs `v0.4.1`, **`54.4%`** of kernel WireGuard's `1,845.8 Mbps` on the same VM; 100% safe Rust under `#![forbid(unsafe_code)]`)
- **UDP goodput:** `~440 Mbps` (`v0.7.0`, **79%** of kernel WireGuard's `~555 Mbps`); `64 B` PPS `50,799 rx pps` @ `0.017 ms` jitter
- **Mobile CGNAT hole punch:** direct `⇄` on first attempt, `30.0 ms` avg RTT, `0.0%` packet loss

## Architecture

```text
crates/
├── zeroweft-core/   # Pure zero-I/O cryptographic state machine
│                    # - Single Ed25519 identity -> derived X25519 + deterministic v4/v6 IPs
│                    # - Hybrid KEM: X25519 + ML-KEM-768 (FIPS 203 algorithm)
│                    # - Data plane AEAD: ChaCha20Poly1305
│                    # - Wire v2 HS_INIT (suite_id 0x01 + mac2 stateless CookieReply 0x04 retry)
│                    # - Pre-signature monotonic timestamp_ns replay guard (persisted to disk)
│                    # - 1024-packet sliding replay window + zero-drop in-band rekey (120s)
│                    # - SignedBlocklist (versioned, anti-rollback, paginated gossip <= 64 pages)
│                    # - NodeCert, DelegationCert & paged SignedRoster (BEP 44 <= 950 B)
├── zeroweft-tun/    # Async L3 TUN abstraction (tun-rs, default MTU 1280)
│                    # - AsyncTun trait (RealTun dual-stack IPv4+IPv6 w/ v4 fallback + MockTun)
├── zeroweft-net/    # Dual-stack UDP transport, discovery, NAT traversal & self-healing
│                    # - PeerTable (cryptokey routing src/dst check, random u32 session indices)
│                    # - EndpointCache (persistent endpoint + last_hs_ts + roster ver + claims)
│                    # - MultiDiscovery: Mainline DHT (BEP 44) + Nostr WSS (kind 30078)
│                    # - AEAD-encrypted PeerAnnouncement + blinded d/t tags + network_epoch
│                    # - Candidate priority: host -> explicit -> STUN reflexive -> UPnP IGD
│                    # - Simultaneous UDP probing, authenticated roaming & Relay -> Direct upgrade
│                    # - Peer-as-Relay (0x06, session-authenticated 1-hop + auto lowest-RTT via can_relay)
│                    # - SignedRoster v2 (type 3) subnet routes + ACLs + safe OS route sync
│                    # - Dynamic Roster/Blocklist/Claim gossip + stateless IPv4/IPv6 Port ACL
│                    # - Live telemetry over 0600 Unix domain IPC socket + JSONL event log
└── zw-cli/          # `zw` binary (init, id, add, invite [--qr], join, up, status, top, stats, doctor,
                     #  hosts, share, party, keygen, relay, blocklist, cert, roster, epoch, service)
```

## Install

### Prebuilt Binaries

Download release archives, `SHA256SUMS.txt`, and Sigstore keyless `.bundle` signatures (`cosign verify-blob`) for Linux (`x86_64`), macOS (`aarch64`), Windows (`x86_64`), and Android preview (`zw-v*-android-arm64.apk`) from [GitHub Releases](https://github.com/herber523/zeroweft/releases). Service templates (`systemd`, `launchd`) and `Dockerfile` live under [`packaging/`](packaging/).

### Build from Source

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p zw-cli
```

CI runs `cargo fmt`, `cargo clippy -D warnings`, and `cargo test --workspace` on Linux, Windows (and macOS on `main` pushes), plus `cargo audit`, `cargo-deny` (`deny.toml`), Python Wire v2 vector verification (`scripts/verify_vectors.py`), a 15-case 5-netns Linux NAT Matrix (including `UDP Blocked → Unblocked` ICE upgrade, mapping loss, relay death, and zero-server auto Peer-Relay), and 10s-per-target libFuzzer smoke tests across 8 fuzz targets (with 60s nightly runs in `fuzz-nightly.yml` and an OSS-Fuzz template under `fuzz/oss-fuzz/`). All four workspace crates compile with `#![forbid(unsafe_code)]`, secret zeroization on drop, and redacted `Debug` output.

## Quickstart (Zero-Config)

Default config path is `~/.config/zeroweft/node.toml` (override with `ZW_CONFIG` or `--config <path>`). On Unix, `zw` writes `node.toml` with mode `0600` and refuses to load configs with group/other permission bits set (`chmod 600 <path>`).

### 1. Initialize identity

```sh
zw init
zw id
```

`zw init` generates a single Ed25519 keypair and writes a minimal `node.toml` (`0600` on Unix) with:
- `dht = true`
- `nostr_relays = ["wss://relay.damus.io", "wss://nos.lol", "wss://relay.primal.net"]`
- Random 32-byte `network_secret` (`network_epoch = 1` default)

When `network_secret` is set, discovery announcements are encrypted with `ChaCha20Poly1305` (key derived from `(network_secret, network_epoch)`) and Nostr `d`/`t` tags are blinded with `blake3::keyed_hash`. Outsiders cannot open announcements, but every member holding the secret can — members see each other's endpoints. X25519 static keys and deterministic virtual IPs (`100.64.0.0/10` IPv4 and `fd7a::/16` IPv6) are derived automatically from the NodeID.

By default (small-network quickstart) the inviting node's own identity is the admin key. For a separate admin key kept offline, initialize with `zw init --separate-admin-key`; tunnel nodes then carry only `admin_pubkey`. See [SECURITY.md](SECURITY.md#admin-tiers-blocklist--epoch-rotation).

### 2. Invite & join a peer

On node A, export an invite URI (note: `zw invite` warns on `stderr` because the URI embeds `network_secret`, the current epoch key—whoever holds it can open current discovery announcements until the epoch is rotated; avoid shell history, logs, and screenshots):

```sh
zw invite
```

On node B, pipe the URI via `stdin` using `zw join -` to keep `network_secret` out of shell history (or use `zw add <peer-node-id> --name peer1` to add manually):

```sh
zw join - --name node-a
```

### 2b. One-claim enrollment (recommended for new members)

Admin creates a one-claim enrollment blob for a named member and sends it privately (valid 15 minutes, first claim only):

```sh
zw invite --enroll bob
```

The new member pipes the compact `zw://e/<base64url>` (~260 chars) URI via stdin — identity, self-signed certificate (7 days, name pre-bound by admin), trust anchor, and `network_secret` are installed automatically, no config editing and no need to send a NodeID back:

```sh
echo '<zw://e/...>' | zw join -
sudo zw up
```

Nodes that trust the admin pubkey admit the member dynamically (over both direct UDP and relay paths) only after cryptographic proof-of-possession in `HS_INIT`; a persisted gossip first-claim registry (claimant-signed `ZWCLAIM2` claims) ensures only the first identity using a delegation is accepted network-wide. Dynamic admission also rejects derived-IPv4 collisions with existing peers.

### 3. Bring up the tunnel

```sh
sudo zw up
zw status     # live telemetry table via local 0600 IPC socket (static fallback when offline)
zw top        # refreshes live topology/RTT/TX/RX view every 1s until Ctrl-C
zw doctor     # diagnose 0600 perms, NAT type (Cone/Symmetric), Nostr latency, UPnP & IPC
zw hosts sync # manage `# BEGIN ZEROWEFT` block in /etc/hosts (`ping bob.zw.internal`)
zw share ./file.zip   # or `zw share :3000` — share over your mesh IP only (never 0.0.0.0)
zw party host --name guest --udp-port 4445  # LAN game beacon forwarder + timed invite
sudo zw up --event-log events.jsonl   # optional dogfooding state-transition log (metadata only)
zw stats      # summarize events.jsonl: counts, discovery success rate, handshake RTT p95
```

`RealTun` configures both the derived IPv4 (`100.64.x.y/10`) and IPv6 ULA (`fd7a::.../16`) addresses (gracefully falling back to IPv4-only if IPv6 is disabled on the host), and `PeerTable` automatically routes every peer's derived `fd7a::.../128` alongside IPv4.

Candidate endpoints are prioritized `host` -> `explicit` -> `STUN reflexive` -> `UPnP IGD` (validated against the SSDP responder's private IPv4 and cleaned up on shutdown), with automatic fallback to Peer-as-Relay (`0x06`) or `RelayClient` and ICE-style promotion back to direct UDP when reachable.

## Optional Explicit Overrides & Tools

Every field (`x25519_private_key`, `x25519_public_key`, `address`, `allowed_ips`, `listen_port`, `mtu`, `endpoint`) can still be overridden explicitly in `node.toml`, along with optional `[discovery]` options:

```toml
[discovery]
dht = true
nostr_relays = ["wss://relay.damus.io", "wss://nos.lol", "wss://relay.primal.net"]
network_secret = "<64-char-hex>"
network_epoch = 1
enable_peer_relay = false
relay_url = "ws://203.0.113.20:51878"
admin_pubkey = "<admin-ed25519-pubkey-hex>"
blocklist_path = "blocklist.bin"
max_blocklist_age_secs = 604800   # default; older blocklist => refuse new handshakes
node_cert_path = "node.cert"
roster_path = "roster.bin"
```

Peers can also specify `relay_peer = "<node-id-hex>"` under `[[peer]]` to traverse dual-symmetric NAT through a public peer in the same mesh running `enable_peer_relay = true` (zero-knowledge `0x06` forwarding).

### Node certificates & paged rosters

```sh
zw cert issue --admin-key <admin-ed25519-private-hex> --node <peer-node-id-hex> --name laptop --days 30 --out node.cert
zw cert verify --admin-pubkey <admin-ed25519-pubkey-hex> --in node.cert
```

When `admin_pubkey` and `node_cert_path` are configured, `zw up` verifies the local `NodeCert` on startup and rejects invalid or expired certificates. `NodeCert` lifetimes are capped at 90 days (`--days` above that is rejected). When `roster_path` is configured, `PeerTable::sync_from_roster` verifies the signed paged roster, enforces monotonic anti-rollback (persisted in `EndpointCache`), and registers all roster peers automatically. Roster ACL rules use `allow:`/`deny:` with `tcp:<port>`, `udp:<port>`, `icmp`, or `any` (e.g. `allow:tcp:22`, `deny:any`), evaluated first-match; an empty rule list means allow-all.

### Blind relay (zero-knowledge WebSocket forwarder)

```sh
zw relay --listen 0.0.0.0:51878
```

### Signed revocation blocklists

```sh
zw blocklist init --key <admin-ed25519-private-hex> --out blocklist.bin
zw blocklist revoke --key <admin-ed25519-private-hex> --in blocklist.bin --node <peer-node-id-hex>
zw blocklist verify --pubkey <admin-ed25519-pubkey-hex> --in blocklist.bin
```

Revocation lists propagate peer-to-peer via paginated `BlocklistGossip` (`0x05`) frames, each capped at `MAX_GOSSIP_PAYLOAD = 1100` bytes. If the newest verified blocklist is older than `max_blocklist_age` (default 7 days), nodes refuse new handshakes until a fresher one is applied.

Revoking a member does not take back discovery visibility: they keep the old `network_secret` and can still open announcements published under it. Rotate the epoch to cut them off:

```sh
zw epoch rotate   # admin: fresh random network_secret, epoch+1, signed ZWEPOCH1 bundle
zw epoch apply    # each non-revoked member: verify bundle, update config, then restart
```

The bundle is gossiped to non-revoked members only, and the discovery switch takes effect on restart. See [SPEC.md](SPEC.md) §10.

### Built-in Split-DNS (`*.zw.internal`)

Zero-dependency RFC 1035 `A`/`AAAA` responder runs automatically inside `zw up` and serves `<peer>.zw.internal` directly from a live `watch<Arc<DnsTable>>` snapshot synced with `PeerTable` (with deterministic collision handling):

- **Config (`[interface]` in `node.toml`):** `dns = true` (default) and optional `dns_listen = "100.64.x.y:53"` (override defaults to `<local_virtual_ipv4>:53`; `zw doctor` warns on LAN-exposed binds).
- **OS integration:** Automatically installs and tears down macOS `/etc/resolver/zw.internal` (symlink & managed-header protected) and Linux `resolvectl` split-DNS hooks; Windows falls back to `zw hosts`.

### Opt-in exit node (IPv4-only)

Exit-node forwarding is strictly opt-in on both gateway and client:

```sh
# On a Linux gateway node (requires root / CAP_NET_ADMIN + iptables):
zw up --advertise-exit-node

# On a Linux or macOS client (peer name or 64-char hex NodeID):
zw up --exit-node my-vps
```

Equivalent `[interface]` keys in `node.toml`: `advertise_exit_node = true` and `exit_node = "my-vps"`.

- **IPv4-only scope:** Exit routing and Linux `iptables` MASQUERADE cover IPv4 only. Public IPv6 client traffic currently bypasses the exit node directly and is dropped by exit servers.
- **Fail-closed setup & loop prevention:** Linux uses `fwmark 0x5A570` / table `51877` with `table main suppress_prefixlength 0` and refuses to start if `SO_MARK`, gateway lookup, or route/NAT setup fails. macOS requires a static `endpoint` on the selected exit `[[peer]]` before installing `0.0.0.0/1` + `128.0.0.0/1`.
- **Auxiliary pinning:** Configured `relay_url` and `nostr_relays` hosts are resolved once at startup and pinned as `/32` routes via the original gateway (DHT/STUN hosts are not pinned).
- **Anti-pivot boundaries:** Exit servers only accept packets destined for their own mesh IP(s) or public IPv4 (blocking LAN, loopback, cloud metadata `169.254.169.254`, and other peers' CGNAT IPs); exit clients only accept exit-peer return traffic destined for their own mesh IP(s). See [SPEC.md](SPEC.md) §11 and [THREAT_MODEL.md](THREAT_MODEL.md).

### Multi-Relay Failover & Signed Relay Discovery (`ZWRL1`)

Configure up to 4 blind relays in `[discovery]` via `relay_urls = ["wss://r1...", "wss://r2..."]` (merged cleanly with legacy `relay_url` for full backwards compatibility):

- **Automatic failover:** Drops or unreachable relays rotate round-robin across `relay_urls` with a 10s per-attempt connect timeout (rate-limited discovery refreshes enforce a 60s cooldown).
- **Dual-transport `ZWRL1` discovery:** The admin signs (Ed25519), AEAD-seals (`network_secret`), and publishes the relay list over both Mainline DHT (BEP-44) and Nostr (`wss://` kind-30078 NIP-33 replaceable events); publishing `count = 0` retires all relays. `zw up` never auto-publishes an empty list, and fresh admins with no cached `seq` run an initial lookup before publishing.
- **Offline admin publishing:** Use `zw relay publish --admin-key <path|-> [--relay-url <URL>...] [--retire] [--seq <u64>]` to sign and publish without keeping the admin private key on tunnel nodes (`--admin-key -` reads stdin up to 1024 bytes into `Zeroizing` memory). When `--seq` is omitted, it performs a best-effort pre-publish lookup and chooses `max(local_cache_seq, discovered_seq) + 1`. Publish failures surface as explicit errors with a 60s retry backoff on `zw up`.
- **Scoped anti-rollback persistence:** `RelayListCache` (`relay_list.json`) is scoped by BLAKE3 `(admin_pubkey, network_secret)` and written atomically via unique temp files (`create_new`, Unix mode `0600`). See [SPEC.md](SPEC.md) §12.

### Android Client (Preview)

Preview Android client built on the embeddable Rust core (`zeroweft-core::enroll` + `Tunnel::status_handle()`), keeping all four core workspace crates `100% #![forbid(unsafe_code)]` while isolating `FdTun` and JNI FFI inside `android/jni` (`catch_unwind` + `OwnedFd`):

- **Storage & VPN service:** Android Keystore AES-GCM atomic state wrapping, `VpnService` with `addDisallowedApplication` self-bypass, and Android 14 `specialUse` Foreground Service.
- **UI & onboarding:** Live mesh view with 60s sparkline and QR / deep-link enrollment with explicit user confirmation.
- **Status:** Verified on tinydroid; prebuilt `zw-v*-android-arm64.apk` is attached to [GitHub Releases](https://github.com/herber523/zeroweft/releases) (real-device NAT/Doze testing is upcoming). See [android/README.md](android/README.md) and [docs/android-spec.md](docs/android-spec.md).

## Upgrading

Upgrade the whole network together. Some changes are deliberately
incompatible: current builds reject unsigned legacy `ZWCLAIM1` enrollment
claims outright (only claimant-signed `ZWCLAIM2` counts), so a mixed
network where some nodes still gossip `ZWCLAIM1` will see those claims
ignored and later claimants rejected. Coordinate the upgrade across all
members, then re-issue invites if an enrollment was in flight.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
