# zeroweft

[![CI](https://github.com/herber523/zeroweft/actions/workflows/ci.yml/badge.svg)](https://github.com/herber523/zeroweft/actions/workflows/ci.yml)

Post-quantum L3 mesh VPN written in pure Rust (`zw` CLI) with no coordination server. Uses public STUN, Mainline DHT (BEP 44), Nostr relays (WSS/443), best-effort UPnP IGD, and an optional zero-knowledge blind relay for discovery and NAT traversal.

- Protocol & wire format: [SPEC.md](SPEC.md)
- Threat model & security policy: [SECURITY.md](SECURITY.md)

## Architecture

```text
crates/
├── zeroweft-core/   # Pure zero-I/O cryptographic state machine
│                    # - Single Ed25519 identity -> derived X25519 + deterministic v4/v6 IPs
│                    # - Hybrid KEM: X25519 + ML-KEM-768 (FIPS 203 algorithm)
│                    # - Data plane AEAD: ChaCha20Poly1305
│                    # - KDF / MAC1 / MAC2 CookieReply (0x04, 37 B, 0.027x amplification)
│                    # - Pre-signature monotonic timestamp_ns replay guard (persisted to disk)
│                    # - 64-bit sliding replay window + zero-drop in-band rekey
│                    # - SignedBlocklist (versioned, anti-rollback revocation)
├── zeroweft-tun/    # Async L3 TUN abstraction (tun-rs, default MTU 1280)
│                    # - AsyncTun trait (RealTun + rootless MockTun)
├── zeroweft-net/    # Dual-stack UDP transport, discovery, NAT traversal & self-healing
│                    # - PeerTable (longest-prefix allowed_ips routing)
│                    # - EndpointCache (persistent Tier 0 endpoint + last_hs_ts)
│                    # - MultiDiscovery: Mainline DHT (BEP 44) + Nostr WSS (kind 30078)
│                    # - AEAD-encrypted PeerAnnouncement + blinded d/t tags + network_epoch
│                    # - Candidate priority: host -> explicit -> STUN reflexive -> UPnP IGD
│                    # - Simultaneous UDP probing, authenticated roaming & Relay -> Direct upgrade
│                    # - Blind WebSocket RelayServer / RelayClient fallback
└── zw-cli/          # `zw` binary (init, id, add, invite, join, up, status, keygen, relay, blocklist)
```

## Install

### Prebuilt Binaries

Download release archives and `SHA256SUMS.txt` for Linux (`x86_64`), macOS (`aarch64`), and Windows (`x86_64`) from [GitHub Releases](https://github.com/herber523/zeroweft/releases).

### Build from Source

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p zw-cli
```

CI runs `cargo fmt`, `cargo clippy -D warnings`, and `cargo test --workspace` on Linux, macOS, and Windows, plus `cargo audit` and 10s-per-target libFuzzer smoke tests (`fuzz_wire_parse`, `fuzz_discovery_parse`, `fuzz_blocklist_parse`).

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

### 3. Bring up the tunnel

```sh
sudo zw up
zw status
```

Candidate endpoints are prioritized `host` -> `explicit` -> `STUN reflexive` -> `UPnP IGD` (validated against the SSDP responder's private IPv4 and cleaned up on shutdown), with automatic fallback to `RelayClient` and ICE-style promotion back to direct UDP when reachable.

## Optional Explicit Overrides & Tools

Every field (`x25519_private_key`, `x25519_public_key`, `address`, `allowed_ips`, `listen_port`, `mtu`, `endpoint`) can still be overridden explicitly in `node.toml`, along with optional `[discovery]` options:

```toml
[discovery]
dht = true
nostr_relays = ["wss://relay.damus.io", "wss://nos.lol", "wss://relay.primal.net"]
network_secret = "<64-char-hex>"
network_epoch = 1
relay_url = "ws://203.0.113.20:51878"
admin_pubkey = "<admin-ed25519-pubkey-hex>"
blocklist_path = "blocklist.bin"
```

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

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
