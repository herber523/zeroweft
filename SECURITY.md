# Security Policy & Threat Model

`zeroweft` is early-stage security software written in pure Rust. It implements the ML-KEM-768 (FIPS 203 algorithm) together with X25519, Ed25519, ChaCha20Poly1305, and BLAKE3. It has **not** undergone an independent third-party cryptographic audit or FIPS 140-3 module certification. For the formal auditor-facing attacker matrix, see [THREAT_MODEL.md](THREAT_MODEL.md).

## Reporting a Vulnerability

Please report suspected vulnerabilities privately via GitHub Security Advisories on `https://github.com/herber523/zeroweft` rather than opening a public issue. Include reproduction steps, affected commit/version, and impact assessment.

We aim to acknowledge reports within 7 days and to ship or document a fix before public disclosure. Please allow up to 90 days for remediation of complex issues before disclosing publicly. There is currently no paid bug-bounty program.

## Supported Versions

Only the latest release is supported with security fixes. The wire protocol is not yet stable: minor releases may break handshake compatibility with older nodes (for example, Wire v2 in v0.3.1 cannot handshake with v0.3.0). Upgrade all nodes in a network together.

## Threat Model

### In-Scope Threats

- **Harvest-Now, Decrypt-Later (HNDL):** Data-plane keys are derived from a hybrid `X25519 + ML-KEM-768` handshake plus static-static X25519 and full transcript binding, protecting captured traffic against both classical and quantum adversaries. This post-quantum guarantee covers *confidentiality only*: identity and admin signatures are Ed25519 (suite `0x02` is reserved for a future ML-DSA identity suite), so a future quantum adversary who breaks Ed25519 could impersonate nodes and forge certificates/blocklists in future interactions — it still could not decrypt previously recorded sessions. The static X25519 key is derived from the Ed25519 seed, so the two cannot be rotated independently and one seed compromise takes both; session keys additionally mix ephemeral X25519 and ML-KEM-768 and never rest on the static key alone.
- **Untrusted discovery infrastructure (DHT / Nostr):** Announcements are Ed25519-signed by the peer's `NodeID`. When `network_secret` is configured, announcements are sealed inside a `ChaCha20Poly1305` envelope (key derived via `blake3::derive_key("zeroweft-announce-aead-v1", &network_secret)`), and Nostr `d`/`t` tags are blinded with `blake3::keyed_hash`. Outsiders therefore cannot open announcements — but `network_secret` is a shared epoch key, so **every member can decrypt every member's announcement and see their endpoints**. Membership is not endpoint-private; see "Revocation does not claw back discovery visibility" below.
- **Untrusted blind relay (`zw relay`):** Relays switch opaque `[dst_node_id: 32 B][zeroweft_packet]` frames and cannot decrypt handshake secrets or L3 payloads.
- **Stateless UDP DoS & replay attacks:** Handshake messages require a valid WireGuard-style BLAKE3 `MAC1` keyed by the recipient's `NodeID`; invalid messages are dropped silently. Unauthenticated `HandshakeChunk`s are rate-limited per source IP (128/s) with a 256-slot bounded reassembler (`MAX_REASSEMBLERS = 256`) so floods from spoofed IPs cannot starve legitimate peers (`CookieReply` `0x04` issues a stateless cookie bound to `(src_ip, receiver_index)`; the initiator retries `HS_INIT` with `mac2` computed over the cookie, Wire v2). Data frames enforce a 1024-packet sliding anti-replay window checked before AEAD decryption and committed only after authentication succeeds. Sessions rekey in-band at least every 120s, and a sender must rekey before its AEAD counter reaches 2^32 frames under one directional key — counters never wrap or repeat under the same keys.
- **Revoked or stolen peer keys:** Peers listed in a verified `SignedBlocklist` are blocked from handshaking (even when a cached Tier 0 endpoint exists), and active sessions are immediately torn down when a newer blocklist is applied. If the newest verified blocklist is older than `max_blocklist_age` (default 7 days), the node refuses **new** handshakes until a fresher signed blocklist arrives, rather than admitting peers against stale revocation data.
- **Local multi-user key leakage:** On Unix systems, `zw-cli` writes `node.toml` with mode `0600` and refuses to load configs with group/other permission bits (`mode & 0o077 != 0`).
- **Invite URI handling:** `zw invite` prints a warning to `stderr` because the URI embeds `network_secret`; pass `zw join -` to read the URI from `stdin` and keep it out of shell history. Treat an invite as the current epoch key/bootstrap credential, not a disposable join ticket: whoever holds it can open current discovery announcements (and see member endpoints) until the epoch is rotated.
- **Membership admission (NodeCert / roster / delegation):** Unknown peers are admitted only with an admin-signed `NodeCert` presented in a `CertPresent` (`0x07`) frame, or a delegated cert issued inside a short-lived (15-minute) admin-signed `DelegationCert` window with the member name pre-bound and lifetime capped at 7 days. Admin-issued `NodeCert` lifetimes are capped at 90 days; verifiers reject longer-lived certs even with a valid admin signature. `CertPresent` is rate-limited per source IP before any Ed25519 verification, and dynamic admission rejects a candidate whose derived IPv4 collides with the local node, a configured peer, or an already-admitted dynamic peer, so a ground keypair cannot hijack an existing member's virtual address. Enrollment delegations are one-claim: the first identity claiming a delegation is recorded (persisted locally and gossiped as `ZWCLAIM2`, signed by the claimant with a timestamp, rate-limited per sending peer); unsigned legacy `ZWCLAIM1` claims are rejected outright, and later claimants under the same delegation are rejected. Signed rosters are anti-rollback versioned, paginated, and verified before any member is added or removed.
- **Per-peer ACLs:** Roster `acl_rules` use `allow:`/`deny:` with `tcp:<port>`, `udp:<port>`, `icmp`, or `any` selectors, evaluated first-match against inbound packets from that peer. An empty rule list is allow-all (the default); a non-empty list with no match denies. ACLs are a coarse port filter, not a substitute for host firewalling.
- **Peer relay abuse:** Peer-as-relay forwarding enforces a 1-hop rule (nested relay frames are rejected), per-sender packet/byte quotas, and sender authentication freshness, so a relaying peer cannot be turned into an open amplifier.
- **Cross-restart handshake replay protection:** `last_hs_ts` is persisted per peer in the endpoint cache file so restarting a node does not allow replaying pre-restart `HS_INIT` packets.
- **Signed, AEAD-sealed relay discovery (`ZWRL1`) & offline admin publishing:** Relay lists published over Mainline DHT (BEP-44) and Nostr (kind `30078`) are Ed25519-signed by `admin_pubkey` and sealed with `ChaCha20Poly1305` derived from `network_secret`. Receivers enforce strict URL validation, monotonic `seq` anti-rollback, a `+300s` future `issued_at` ceiling, and BLAKE3 `(admin_pubkey, network_secret)` scoping in `RelayListCache` (written atomically via unique temp files with `create_new` and Unix mode `0600`). Nodes do not need the live admin private key to stay configured: offline admins publish updates or retirements (`--retire`) via `zw relay publish --admin-key <path|->` (key material wrapped in `zeroize::Zeroizing`, stdin bounded to 1024 bytes, optional `--seq` with pre-publish discovery lookup when omitted). `zw up` never auto-publishes an empty relay list, and publish errors/rejections fail loudly rather than silently dropping updates.

### Out-of-Scope Threats

- **Compromised endpoint OS or root attacker:** An attacker with root/kernel access on a participating device can read memory, TUN traffic, and private keys.
- **Global passive traffic analysis:** Packet timing, sizes, and burst patterns are not obfuscated (no cover traffic or constant-rate padding).
- **Transport metadata visibility:** Public STUN servers, Nostr relays, DHT peers, and optional blind relays can observe the connecting socket's source IP/port and timing. Note that even with `network_secret` enabled, the outer Nostr event uses an ephemeral secp256k1 keypair and blinded tags, so relays still observe the WebSocket connection metadata.
- **Admin key compromise:** Whoever holds the admin private key can admit, rename, or revoke any member, and sign epoch rotations. The design limits blast radius (short-lived delegations, anti-rollback manifests) but cannot prevent a compromised admin from abusing the network until every node rotates `admin_pubkey` out-of-band. Note the default small-network tier makes the inviting node's identity the admin key, so that node's compromise *is* admin compromise; `zw init --separate-admin-key` keeps the admin private key offline instead (see "Admin tiers" below).
- **Enrollment blob interception:** A `zw://e/` enrollment URI is a bearer credential for its 15-minute window, and it also embeds the current epoch key (`network_secret`). Anyone who obtains it first can claim the pre-bound name, and anyone holding it can open current discovery announcements until the epoch is rotated. Transmit it over a trusted channel; the one-claim registry bounds the identity damage to a single named identity that the admin can revoke, but only an epoch rotation takes back the discovery visibility.
- **Revocation does not claw back discovery visibility:** A revoked member keeps the old `network_secret` and any cached endpoints. Blocklisting stops their handshakes, but they can still open announcements published under the old secret. To cut them off, the admin must also rotate the epoch (`zw epoch rotate`, distributing the admin-signed `ZWEPOCH1` bundle to non-revoked members only; members run `zw epoch apply` and restart to switch discovery). Until members restart on the new epoch, the old visibility persists.
- **Side-channel attacks on shared hosts:** While `zeroize` wipes secret material on drop and MAC1 comparison is constant-time, `zeroweft` relies on upstream pure-Rust crates for arithmetic constant-time behavior.

## Admin Tiers, Blocklist & Epoch Rotation

`SignedBlocklist` provides decentralized peer revocation without a central control plane. The admin key also signs certificates, rosters, delegations, and epoch bundles. Two tiers are supported:

- **Small network (default quickstart):** the admin is a node identity — the inviting node's own Ed25519 key signs, and members set `[discovery].admin_pubkey` to that node's `NodeID`. Convenient, but that node's compromise is admin compromise.
- **Separate admin key (advanced):** `zw init --separate-admin-key` creates a distinct admin keypair whose private key is stored offline, never on tunnel nodes; nodes carry only the 32-byte `admin_pubkey`. Recommended once the network matters. Losing the offline key means no admissions, revocations, or rotations until `admin_pubkey` is replaced out-of-band on every node.
- **Manifest distribution:** Administrators distribute the signed binary manifest (`blocklist.bin`) out-of-band (file copy, HTTP, git, etc.) to nodes configured with `blocklist_path`; blocklists also propagate by encrypted gossip.
- **Anti-rollback versioning:** `BlocklistState` strictly requires each newly applied manifest to have `version > current_version`, preventing attackers from replaying an older manifest to un-revoke a peer.
- **Staleness fails closed:** past `max_blocklist_age` (default 7 days since the newest verified blocklist's `issued_at`), nodes refuse new handshakes until a fresher blocklist is applied. Re-issue the blocklist before the limit even if nothing changed. Note the operational tension in the advanced tier: with `--separate-admin-key` this means bringing the offline key out to re-sign at least every 7 days (default), or the network refuses new handshakes. Short revocation freshness and a truly offline admin key pull against each other; raising `max_blocklist_age` trades freshness for a lighter re-signing cadence — choose deliberately, per network.
- **Epoch rotation cuts discovery:** `zw epoch rotate` generates a fresh random `network_secret`, bumps `network_epoch`, and signs a `SignedEpochKey` bundle gossiped as `ZWEPOCH1` to non-revoked members only. Members run `zw epoch apply` (verifies the admin signature and epoch anti-rollback, updates config) and restart to switch discovery to the new epoch. Rotation — not revocation alone — is what ends a revoked member's ability to find and open announcements; the blocklist is still required to stop handshakes from cached endpoints.
- **Admin key compromise recovery:** If the admin private key is compromised, rotate `admin_pubkey` out-of-band on every node, initialize a fresh v1 blocklist signed by the replacement key (`zw blocklist init`), re-revoke any compromised peers, and rotate the epoch under the new admin key.

## Assurance Practices

Current measures (no third-party audit yet):

- **Fuzzing:** `fuzz/` contains libFuzzer targets for wire, wire v2 packets/reassembler, discovery, blocklist, cert, roster (including v2 routes/ACLs), ACL packet parser, and compact `zw://e/` enroll URI parser. CI runs 10s smoke tests per PR, `.github/workflows/fuzz-nightly.yml` runs 60s nightly campaigns, and `fuzz/oss-fuzz/` provides a ready-to-submit Google OSS-Fuzz template.
- **Specification and vectors:** `SPEC.md` documents the wire format; `crates/zeroweft-core/tests/vectors.rs` pins deterministic test vectors so independent implementations can verify compatibility.
- **CI gates:** Three-OS test/lint, `cargo audit` (plus the audit-ignore expiry check below, once its workflow step is added), and fuzz smoke must pass before merge.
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
- **Tracked upstream advisories:** `RUSTSEC-2026-0387` (transitive via `k256 0.13.4`, ephemeral NIP-01 Nostr signing only) and `RUSTSEC-2026-0620` (`curve25519-dalek 4.1.4`, no upstream 4.x patch yet) are temporarily ignored in `.cargo/audit.toml` and CI until 2027-03-31, tracked in [Issue #6](https://github.com/herber523/zeroweft/issues/6). The expiry date is recorded in both this file and `.cargo/audit.toml`; `scripts/check_audit_ignores.sh` parses it from both places and exits non-zero once it has passed (or if no expiry is recorded), so the ignores cannot silently become permanent. CI should run it alongside `cargo audit`:

  ```yaml
  - name: Check cargo-audit ignore expiry
    run: sh scripts/check_audit_ignores.sh
  ```

  Note: this step still needs to be added to `.github/workflows/ci.yml` manually by a maintainer — workflow files cannot be pushed through the connector used for this change, so the script and this documentation land first and the workflow step follows.
