# Security Policy & Threat Model

`zeroweft` is early-stage security software written in pure Rust. It implements the ML-KEM-768 (FIPS 203 algorithm) together with X25519, Ed25519, ChaCha20Poly1305, and BLAKE3. It has **not** undergone an independent third-party cryptographic audit or FIPS 140-3 module certification. For the formal auditor-facing attacker matrix, see [THREAT_MODEL.md](THREAT_MODEL.md).

## Reporting a Vulnerability

Please report suspected vulnerabilities privately via GitHub Security Advisories on `https://github.com/herber523/zeroweft` rather than opening a public issue. Include reproduction steps, affected commit/version, and impact assessment.

We aim to acknowledge reports within 7 days and to ship or document a fix before public disclosure. Please allow up to 90 days for remediation of complex issues before disclosing publicly. There is currently no paid bug-bounty program.

## Supported Versions

Only the latest release is supported with security fixes. The wire protocol is not yet stable: minor releases may break handshake compatibility with older nodes (for example, Wire v2 in v0.3.1 cannot handshake with v0.3.0). Upgrade all nodes in a network together.

## Threat Model

### In-Scope Threats

- **Harvest-Now, Decrypt-Later (HNDL):** Data-plane keys are derived from a hybrid `X25519 + ML-KEM-768` handshake plus static-static X25519 and full transcript binding, protecting captured traffic against both classical and quantum adversaries.
- **Untrusted discovery infrastructure (DHT / Nostr):** Announcements are Ed25519-signed by the peer's `NodeID`. When `network_secret` is configured, announcements are sealed inside a `ChaCha20Poly1305` envelope (key derived via `blake3::derive_key("zeroweft-announce-aead-v1", &network_secret)`), and Nostr `d`/`t` tags are blinded with `blake3::keyed_hash`.
- **Untrusted blind relay (`zw relay`):** Relays switch opaque `[dst_node_id: 32 B][zeroweft_packet]` frames and cannot decrypt handshake secrets or L3 payloads.
- **Stateless UDP DoS & replay attacks:** Handshake messages require a valid WireGuard-style BLAKE3 `MAC1` keyed by the recipient's `NodeID`; invalid messages are dropped silently. Unauthenticated `HandshakeChunk`s are rate-limited per source IP (128/s) with a 256-slot bounded reassembler (`MAX_REASSEMBLERS = 256`) so floods from spoofed IPs cannot starve legitimate peers (`CookieReply` `0x04` issues a stateless cookie bound to `(src_ip, receiver_index)`; the initiator retries `HS_INIT` with `mac2` computed over the cookie, Wire v2). Data frames enforce a 64-bit sliding anti-replay window checked before AEAD decryption and committed only after authentication succeeds.
- **Revoked or stolen peer keys:** Peers listed in a verified `SignedBlocklist` are blocked from handshaking (even when a cached Tier 0 endpoint exists), and active sessions are immediately torn down when a newer blocklist is applied.
- **Local multi-user key leakage:** On Unix systems, `zw-cli` writes `node.toml` with mode `0600` and refuses to load configs with group/other permission bits (`mode & 0o077 != 0`).
- **Invite URI handling:** `zw invite` prints a warning to `stderr` because the URI embeds `network_secret`; pass `zw join -` to read the URI from `stdin` and keep it out of shell history.
- **Membership admission (NodeCert / roster / delegation):** Unknown peers are admitted only with an admin-signed `NodeCert` presented in a `CertPresent` (`0x07`) frame, or a delegated cert issued inside a short-lived (15-minute) admin-signed `DelegationCert` window with the member name pre-bound and lifetime capped at 7 days. `CertPresent` is rate-limited per source IP before any Ed25519 verification. Enrollment delegations are one-claim: the first identity claiming a delegation is recorded (persisted locally and gossiped as `ZWCLAIM1`); later claimants under the same delegation are rejected. Signed rosters are anti-rollback versioned, paginated, and verified before any member is added or removed.
- **Peer relay abuse:** Peer-as-relay forwarding enforces a 1-hop rule (nested relay frames are rejected), per-sender packet/byte quotas, and sender authentication freshness, so a relaying peer cannot be turned into an open amplifier.
- **Cross-restart handshake replay protection:** `last_hs_ts` is persisted per peer in the endpoint cache file so restarting a node does not allow replaying pre-restart `HS_INIT` packets.

### Out-of-Scope Threats

- **Compromised endpoint OS or root attacker:** An attacker with root/kernel access on a participating device can read memory, TUN traffic, and private keys.
- **Global passive traffic analysis:** Packet timing, sizes, and burst patterns are not obfuscated (no cover traffic or constant-rate padding).
- **Transport metadata visibility:** Public STUN servers, Nostr relays, DHT peers, and optional blind relays can observe the connecting socket's source IP/port and timing. Note that even with `network_secret` enabled, the outer Nostr event uses an ephemeral secp256k1 keypair and blinded tags, so relays still observe the WebSocket connection metadata.
- **Admin key compromise:** Whoever holds the admin private key can admit, rename, or revoke any member. The design limits blast radius (offline admin, short-lived delegations, anti-rollback manifests) but cannot prevent a compromised admin from abusing the network until every node rotates `admin_pubkey` out-of-band.
- **Enrollment blob interception:** A `zw://e/` enrollment URI is a bearer credential for its 15-minute window. Anyone who obtains it first can claim the pre-bound name. Transmit it over a trusted channel; the one-claim registry bounds the damage to a single named identity that the admin can revoke.
- **Side-channel attacks on shared hosts:** While `zeroize` wipes secret material on drop and MAC1 comparison is constant-time, `zeroweft` relies on upstream pure-Rust crates for arithmetic constant-time behavior.

## Blocklist Admin Model

`SignedBlocklist` provides decentralized peer revocation without a central control plane:

- **Offline admin key storage:** The Ed25519 admin private key used for `zw blocklist init` and `zw blocklist revoke` should live offline (never on tunnel nodes). Only the 32-byte admin public key is placed in `[discovery].admin_pubkey`.
- **Manifest distribution:** Administrators distribute the signed binary manifest (`blocklist.bin`) out-of-band (file copy, HTTP, git, etc.) to nodes configured with `blocklist_path`.
- **Anti-rollback versioning:** `BlocklistState` strictly requires each newly applied manifest to have `version > current_version`, preventing attackers from replaying an older manifest to un-revoke a peer.
- **Admin key compromise recovery:** If the admin private key is compromised, rotate `admin_pubkey` out-of-band on every node, initialize a fresh v1 blocklist signed by the replacement key (`zw blocklist init`), and re-revoke any compromised peers.

## Assurance Practices

Current measures (no third-party audit yet):

- **Fuzzing:** `fuzz/` contains libFuzzer targets for wire, wire v2 packets/reassembler, discovery, blocklist, cert, roster (including v2 routes/ACLs), ACL packet parser, and compact `zw://e/` enroll URI parser. CI runs 10s smoke tests per PR, `.github/workflows/fuzz-nightly.yml` runs 60s nightly campaigns, and `fuzz/oss-fuzz/` provides a ready-to-submit Google OSS-Fuzz template.
- **Specification and vectors:** `SPEC.md` documents the wire format; `crates/zeroweft-core/tests/vectors.rs` pins deterministic test vectors so independent implementations can verify compatibility.
- **CI gates:** Three-OS test/lint, `cargo audit`, and fuzz smoke must pass before merge.
- **Release integrity:** Release archives and `SHA256SUMS.txt` are signed in `.github/workflows/release.yml` using Sigstore keyless `cosign` (`.bundle` files). Verify with:

  ```sh
  sha256sum -c SHA256SUMS.txt
  cosign verify-blob \
    --bundle zw-<version>-<target>.tar.gz.bundle \
    --certificate-identity-regexp 'https://github.com/herber523/zeroweft/.*' \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    zw-<version>-<target>.tar.gz
  ```

- **Known gaps:** No independent cryptographic audit, no formal verification of the handshake, no reproducible-build guarantee, and no paid bug bounty. These are tracked as future work; do not treat zeroweft as audited security software.
- **Tracked upstream advisories:** `RUSTSEC-2026-0387` (transitive via `k256 0.13.4`, ephemeral NIP-01 Nostr signing only) and `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.4`, no upstream 4.x patch yet) are temporarily ignored in `.cargo/audit.toml` and CI until 2027-03-31, tracked in [Issue #6](https://github.com/herber523/zeroweft/issues/6).
