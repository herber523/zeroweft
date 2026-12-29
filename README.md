# zeroweft

Post-quantum L3 mesh VPN written in pure Rust (`zw` CLI) with no coordination server. Uses public STUN, Mainline DHT (BEP 44), Nostr relays, and an optional zero-knowledge blind relay for discovery and NAT traversal.

## Architecture

```text
crates/
├── zeroweft-core/   # Pure zero-I/O cryptographic state machine
│                    # - Single Ed25519 identity -> derived X25519 + deterministic v4/v6 IPs
│                    # - Hybrid KEM: X25519 + ML-KEM-768 (FIPS 203 algorithm)
│                    # - Data plane AEAD: ChaCha20Poly1305
│                    # - KDF/MAC1: BLAKE3 + zeroize secret wiping
│                    # - Chunked handshake (<= 1000 B/chunk, zero IP frag)
│                    # - 64-bit sliding replay window + zero-drop in-band rekey
│                    # - SignedBlocklist (versioned, anti-rollback revocation)
├── zeroweft-tun/    # Async L3 TUN abstraction (tun-rs, default MTU 1280)
│                    # - AsyncTun trait (RealTun + rootless MockTun)
├── zeroweft-net/    # Dual-stack UDP transport & discovery
│                    # - PeerTable (longest-prefix allowed_ips routing)
│                    # - EndpointCache (persistent Tier 0 direct reconnect)
│                    # - Discovery: DhtDiscovery (BEP 44), NostrDiscovery (kind 30078), MultiDiscovery
│                    # - Multi-candidate simultaneous UDP hole punching + roaming
│                    # - Blind WebSocket RelayServer / RelayClient fallback
└── zw-cli/          # `zw` binary (init, id, add, up, status, keygen, relay, blocklist)
```

## Build & Test

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p zw-cli
```

## Quickstart (Zero-Config)

Default config path is `~/.config/zeroweft/node.toml` (override with `ZW_CONFIG` or `--config <path>`).

### 1. Initialize identity

```sh
zw init
zw id
```

`zw init` generates a single Ed25519 keypair and writes a minimal `node.toml` (mode `0600` on Unix) with `dht = true`, default public Nostr relays (`wss://relay.damus.io`, `wss://nos.lol`, `wss://relay.primal.net`), and a random `network_secret`. When `network_secret` is set, discovery announcements are encrypted with `ChaCha20Poly1305` (key derived via `blake3::derive_key("zeroweft-announce-aead-v1", &network_secret)`) and Nostr `d`/`t` tags are blinded with `blake3::keyed_hash`. X25519 static keys and deterministic virtual IPs (`100.64.0.0/10` IPv4 and `fd7a::/16` IPv6) are derived automatically from the NodeID.

On Unix, `zw` refuses to load a config containing `private_key` if group/other permission bits are set (`chmod 600 <path>`).

### 2. Add a peer

```sh
zw add <peer-node-id> --name laptop
```

### 3. Bring up the tunnel

```sh
sudo zw up
zw status
```

## Optional Explicit Overrides & Tools

Every field (`x25519_private_key`, `x25519_public_key`, `address`, `allowed_ips`, `listen_port`, `mtu`, `endpoint`) can still be overridden explicitly in `node.toml`, along with optional `[discovery]` options:

```toml
[discovery]
dht = true
nostr_relays = ["wss://relay.damus.io"]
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
