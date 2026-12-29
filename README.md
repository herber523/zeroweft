# zeroweft

**Post-quantum, no coordination server L3 mesh VPN in pure Rust.**

`zeroweft` weaves isolated machines into an encrypted Layer-3 network without a coordination server, without manual IP allocation, and without trusting any third-party infrastructure.

- **Post-Quantum Forward Secrecy (HNDL-proof)**: Hybrid `X25519 + ML-KEM-768` (FIPS 203 algorithm) key exchange with zero-drop in-band rekeying.
- **No-Coordination-Server Rendezvous**: Discovers peer endpoints over **BitTorrent Mainline DHT (BEP 44)** and/or **Nostr Relays (WSS 443)**, with built-in RFC 5389 STUN reflexive IP discovery and simultaneous UDP hole punching.
- **Zero-Config Identity & Addressing**: One `Ed25519` keypair per node derives everything—your `NodeID`, your static `X25519` key (birational curve conversion), and your deterministic virtual IPv4 (`100.64.0.0/10`) and IPv6 ULA (`fd7a::/16`).
- **Blind Relay Fallback**: Optional zero-knowledge WebSocket relay (`zw relay`) for dual-symmetric NAT or UDP-blocked corporate networks.
- **Cryptographic Revocation**: Admin-signed, versioned, anti-rollback `SignedBlocklist` enforced locally on every node—even against cached direct endpoints.

---

## Quickstart (3 Commands, Zero TOML Editing)

### Build from source

```sh
git clone https://github.com/herber523/zeroweft.git
cd zeroweft
cargo build --release -p zw-cli
# Binary: ./target/release/zw
```

### Connect two machines

**Machine A:**
```sh
zw init          # Generates Ed25519 identity + deterministic virtual IP in ~/.config/zeroweft/node.toml
zw id            # Prints your NodeID and virtual IPv4/IPv6
```

**Machine B:**
```sh
zw init
zw add <Machine-A-NodeID> --name macbook
```

**Machine A:**
```sh
zw add <Machine-B-NodeID> --name linux-box
```

**Both machines:**
```sh
sudo zw up
```

Now ping Machine B using its derived `100.64.x.y` IP (shown by `zw status`). No static IP configuration, no central coordinator, no manual subnetting.

---

## Architecture

`zeroweft` separates cryptography, transport, discovery, and OS networking into four single-responsibility crates:

```text
                    +---------------------------------------+
                    |                zw-cli                 |
                    |  init / id / add / up / status /      |
                    |  relay / blocklist                    |
                    +-------------------+-------------------+
                                        |
              +-------------------------+-------------------------+
              |                                                   |
              v                                                   v
+---------------------------+                       +---------------------------+
|       zeroweft-tun        |                       |       zeroweft-net        |
|  AsyncTun (tun-rs / Mock) |<---- L3 IP packets -->|  Dual-stack UDP + STUN    |
|  Default MTU: 1280        |                       |  PeerTable & EndpointCache|
+---------------------------+                       |  Discovery: DHT / Nostr   |
                                                    |  Blind WS Relay Fallback  |
                                                    +-------------+-------------+
                                                                  |
                                                                  v
                                                    +---------------------------+
                                                    |       zeroweft-core       |
                                                    |  Pure zero-I/O state mach |
                                                    |  X25519 + ML-KEM-768      |
                                                    |  ChaCha20-Poly1305 + B3   |
                                                    |  Chunking + Replay + Rekey|
                                                    |  SignedBlocklist          |
                                                    +---------------------------+
```

---

## Cryptographic & Wire Design

| Layer | Primitive | Notes |
| :--- | :--- | :--- |
| **Key Exchange** | Hybrid `X25519 + ML-KEM-768` | ML-KEM-768 (FIPS 203 algorithm, Level 3); protects recorded traffic against Harvest-Now-Decrypt-Later |
| **Node Identity** | `Ed25519` (32-byte `NodeID`) | Also derives static `X25519` key & deterministic virtual IPv4/IPv6 |
| **Data Plane AEAD** | `ChaCha20-Poly1305` | 256-bit key (128-bit post-quantum security against Grover); constant-time without AES-NI |
| **KDF & DoS MAC1** | `BLAKE3` | Stateless `MAC1` silently drops unauthenticated packets with 0-byte response |
| **Memory Hygiene** | `zeroize` | Ephemeral secrets wiped on drop |

### Wire Overhead & MTU Safety

Post-quantum handshakes (`HS_INIT` = **1,373 B**, `HS_RESP` = **1,241 B**) exceed the safe 1,232-byte IPv6 UDP payload limit. Instead of relying on fragile IP fragmentation:

- **Handshake frames** are split by a 5-byte `HandshakeChunk` header into `<= 1,000 B` UDP datagrams (2 datagrams per flight, zero IP fragmentation).
- **Data frames** are never fragmented (`13 B` header + `16 B` Poly1305 tag = **29 B overhead**) and map 1:1 to TUN packets (`MTU = 1280`).
- **Rekeying** runs strictly in-band inside the active tunnel with zero packet drop.

---

## Advanced Usage

### Optional Blind Relay (for Dual-Symmetric NAT / Blocked UDP)

Run a zero-knowledge WebSocket forwarder on any VPS or home box—it routes opaque encrypted frames by 32-byte `NodeID` and never sees plaintext:

```sh
zw relay --listen 0.0.0.0:51878
```

Add to `[discovery]` in `~/.config/zeroweft/node.toml`:

```toml
[discovery]
dht = true
nostr_relays = ["wss://relay.damus.io"]
relay_url = "ws://<relay-host>:51878"
```

### Signed Revocation Blocklist

Revoke a compromised device without a central server. Every node verifies the admin signature and enforces monotonic version numbers (anti-rollback):

```sh
# 1. Create a signed v1 blocklist
zw blocklist init --key <admin-ed25519-priv-hex> --out blocklist.bin

# 2. Revoke a compromised NodeID (bumps version and re-signs)
zw blocklist revoke --key <admin-ed25519-priv-hex> --in blocklist.bin --node <peer-node-id-hex>

# 3. Verify signature and inspect revoked nodes
zw blocklist verify --pubkey <admin-ed25519-pub-hex> --in blocklist.bin
```

---

## Development & Testing

```sh
# Run all unit & end-to-end integration tests (rootless, no sudo required)
cargo test --workspace

# Lint with zero warnings
cargo clippy --workspace --all-targets -- -D warnings
```

## Status

`zeroweft` is an active experimental project. Live macOS (`utun`) <-> Linux (`tun`) encrypted L3 tunneling and STUN reflexive discovery have been verified end-to-end; the wire protocol has not undergone a formal third-party cryptographic audit.

## License

MIT / Apache-2.0
