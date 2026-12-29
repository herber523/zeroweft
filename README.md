# zeroweft

[![CI](https://github.com/herber523/zeroweft/actions/workflows/ci.yml/badge.svg)](https://github.com/herber523/zeroweft/actions/workflows/ci.yml)

Post-quantum L3 mesh VPN written in pure Rust (`zw` CLI) with no coordination server. Uses public STUN, Mainline DHT (BEP 44), Nostr relays (WSS/443), best-effort UPnP IGD, and an optional zero-knowledge blind relay for discovery and NAT traversal.

- Protocol & wire format: [SPEC.md](SPEC.md)
- Threat model & security policy: [SECURITY.md](SECURITY.md) | [THREAT_MODEL.md](THREAT_MODEL.md)
- Measured benchmarks & reproduction scripts: [BENCHMARKS.md](BENCHMARKS.md)

## Architecture

```text
crates/
├── zeroweft-core/   # Pure zero-I/O cryptographic state machine
│                    # - Single Ed25519 identity -> derived X25519 + deterministic v4/v6 IPs
│                    # - Hybrid KEM: X25519 + ML-KEM-768 (FIPS 203 algorithm)
│                    # - Data plane AEAD: ChaCha20Poly1305
│                    # - Wire v2 HS_INIT (suite_id 0x01 + mac2 stateless CookieReply 0x04 retry)
│                    # - Pre-signature monotonic timestamp_ns replay guard (persisted to disk)
│                    # - 64-bit sliding replay window + zero-drop in-band rekey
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
                     #  hosts, share, party, keygen, relay, blocklist, cert, roster, service)
```

## Install

### Prebuilt Binaries

Download release archives, `SHA256SUMS.txt`, and Sigstore keyless `.bundle` signatures (`cosign verify-blob`) for Linux (`x86_64`), macOS (`aarch64`), and Windows (`x86_64`) from [GitHub Releases](https://github.com/herber523/zeroweft/releases). Service templates (`systemd`, `launchd`), `Dockerfile`, and a Homebrew formula live under [`packaging/`](packaging/).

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

When `network_secret` is set, discovery announcements are encrypted with `ChaCha20Poly1305` (key derived from `(network_secret, network_epoch)`) and Nostr `d`/`t` tags are blinded with `blake3::keyed_hash`. Bumping `network_epoch` (or rotating `network_secret`) invalidates all old announcements. X25519 static keys and deterministic virtual IPs (`100.64.0.0/10` IPv4 and `fd7a::/16` IPv6) are derived automatically from the NodeID.

### 2. Invite & join a peer

On node A, export an invite URI (note: `zw invite` warns on `stderr` because the URI embeds `network_secret`—avoid shell history, logs, and screenshots):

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

Nodes that trust the admin pubkey admit the member dynamically (over both direct UDP and relay paths) only after cryptographic proof-of-possession in `HS_INIT`; a persisted gossip first-claim registry ensures only the first identity using a delegation is accepted network-wide.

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
node_cert_path = "node.cert"
roster_path = "roster.bin"
```

Peers can also specify `relay_peer = "<node-id-hex>"` under `[[peer]]` to traverse dual-symmetric NAT through a public peer in the same mesh running `enable_peer_relay = true` (zero-knowledge `0x06` forwarding).

### Node certificates & paged rosters

```sh
zw cert issue --admin-key <admin-ed25519-private-hex> --node <peer-node-id-hex> --name laptop --days 30 --out node.cert
zw cert verify --admin-pubkey <admin-ed25519-pubkey-hex> --in node.cert
```

When `admin_pubkey` and `node_cert_path` are configured, `zw up` verifies the local `NodeCert` on startup and rejects invalid or expired certificates. When `roster_path` is configured, `PeerTable::sync_from_roster` verifies the signed paged roster, enforces monotonic anti-rollback (persisted in `EndpointCache`), and registers all roster peers automatically.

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

Revocation lists propagate peer-to-peer via paginated `BlocklistGossip` (`0x05`) frames, each capped at `MAX_GOSSIP_PAYLOAD = 1100` bytes.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
