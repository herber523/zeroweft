# Security Policy & Threat Model

`zeroweft` is early-stage security software written in pure Rust. It implements the ML-KEM-768 (FIPS 203 algorithm) together with X25519, Ed25519, ChaCha20Poly1305, and BLAKE3. It has **not** undergone an independent third-party cryptographic audit or FIPS 140-3 module certification.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately via GitHub Security Advisories on `https://github.com/herber523/zeroweft` rather than opening a public issue. Include reproduction steps, affected commit/version, and impact assessment.

## Threat Model

### In-Scope Threats

- **Harvest-Now, Decrypt-Later (HNDL):** Data-plane keys are derived from a hybrid `X25519 + ML-KEM-768` handshake plus static-static X25519 and full transcript binding, protecting captured traffic against both classical and quantum adversaries.
- **Untrusted discovery infrastructure (DHT / Nostr):** Announcements are Ed25519-signed by the peer's `NodeID`. When `network_secret` is configured, announcements are sealed inside a `ChaCha20Poly1305` envelope (key derived via `blake3::derive_key("zeroweft-announce-aead-v1", &network_secret)`), and Nostr `d`/`t` tags are blinded with `blake3::keyed_hash`.
- **Untrusted blind relay (`zw relay`):** Relays switch opaque `[dst_node_id: 32 B][zeroweft_packet]` frames and cannot decrypt handshake secrets or L3 payloads.
- **Stateless UDP DoS & replay attacks:** Handshake messages require a valid WireGuard-style BLAKE3 `MAC1` keyed by the recipient's `NodeID`; invalid messages are dropped silently. Unauthenticated `HandshakeChunk`s are rate-limited per source IP (128/s) with a 256-slot bounded reassembler (`MAX_REASSEMBLERS = 256`) so floods from spoofed IPs cannot starve legitimate peers (`CookieReply` `0x04` wire framing is reserved for future `MAC2` retry support). Data frames enforce a 64-bit sliding anti-replay window checked before AEAD decryption and committed only after authentication succeeds.
- **Revoked or stolen peer keys:** Peers listed in a verified `SignedBlocklist` are blocked from handshaking (even when a cached Tier 0 endpoint exists), and active sessions are immediately torn down when a newer blocklist is applied.
- **Local multi-user key leakage:** On Unix systems, `zw-cli` writes `node.toml` with mode `0600` and refuses to load configs with group/other permission bits (`mode & 0o077 != 0`).
- **Invite URI handling:** `zw invite` prints a warning to `stderr` because the URI embeds `network_secret`; pass `zw join -` to read the URI from `stdin` and keep it out of shell history.
- **Cross-restart handshake replay protection:** `last_hs_ts` is persisted per peer in the endpoint cache file so restarting a node does not allow replaying pre-restart `HS_INIT` packets.

### Out-of-Scope Threats

- **Compromised endpoint OS or root attacker:** An attacker with root/kernel access on a participating device can read memory, TUN traffic, and private keys.
- **Global passive traffic analysis:** Packet timing, sizes, and burst patterns are not obfuscated (no cover traffic or constant-rate padding).
- **Transport metadata visibility:** Public STUN servers, Nostr relays, DHT peers, and optional blind relays can observe the connecting socket's source IP/port and timing. Note that even with `network_secret` enabled, the outer Nostr event uses an ephemeral secp256k1 keypair and blinded tags, so relays still observe the WebSocket connection metadata.
- **Side-channel attacks on shared hosts:** While `zeroize` wipes secret material on drop and MAC1 comparison is constant-time, `zeroweft` relies on upstream pure-Rust crates for arithmetic constant-time behavior.

## Blocklist Admin Model

`SignedBlocklist` provides decentralized peer revocation without a central control plane:

- **Offline admin key storage:** The Ed25519 admin private key used for `zw blocklist init` and `zw blocklist revoke` should live offline (never on tunnel nodes). Only the 32-byte admin public key is placed in `[discovery].admin_pubkey`.
- **Manifest distribution:** Administrators distribute the signed binary manifest (`blocklist.bin`) out-of-band (file copy, HTTP, git, etc.) to nodes configured with `blocklist_path`.
- **Anti-rollback versioning:** `BlocklistState` strictly requires each newly applied manifest to have `version > current_version`, preventing attackers from replaying an older manifest to un-revoke a peer.
- **Admin key compromise recovery:** If the admin private key is compromised, rotate `admin_pubkey` out-of-band on every node, initialize a fresh v1 blocklist signed by the replacement key (`zw blocklist init`), and re-revoke any compromised peers.
