# zeroweft

Post-quantum, zero-server L3 VPN written in pure Rust (`zw` CLI).

## Architecture

```text
crates/
├── zeroweft-core/   # Pure zero-I/O cryptographic state machine
│                    # - Hybrid KEM: X25519 + ML-KEM-768 (FIPS 203)
│                    # - Auth/NodeID: Ed25519 (32-byte public key)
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
└── zw-cli/          # `zw` binary (keygen, up, status, relay, blocklist)
```

## Build & Test

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p zw-cli
```

## Quickstart

### 1. Generate node identity

```sh
zw keygen > zeroweft.toml
```

Share the printed `public_key` (`NodeID`) and `x25519_public_key` with peers, and add each peer's `[[peer]]` block. Optionally enable decentralized discovery or relay fallback under `[discovery]`:

```toml
[discovery]
dht = true
nostr_relays = ["wss://relay.damus.io"]
relay_url = "ws://203.0.113.20:51878"
admin_pubkey = "<admin-ed25519-pubkey-hex>"
blocklist_path = "blocklist.bin"
```

### 2. Start the tunnel

```sh
sudo zw up --config zeroweft.toml
zw status --config zeroweft.toml
```

### 3. Run an optional blind relay (zero-knowledge WebSocket forwarder)

```sh
zw relay --listen 0.0.0.0:51878
```

### 4. Manage signed revocation blocklists

```sh
# Initialize signed v1 empty blocklist
zw blocklist init --key <admin-ed25519-private-hex> --out blocklist.bin

# Revoke a peer (bumps version monotonically and re-signs)
zw blocklist revoke --key <admin-ed25519-private-hex> --in blocklist.bin --node <peer-node-id-hex>

# Verify signature and list revoked NodeIDs
zw blocklist verify --pubkey <admin-ed25519-pubkey-hex> --in blocklist.bin
```
