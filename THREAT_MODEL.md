# zeroweft Threat Model

This document is an engineering-grade threat model for external security review of `zeroweft`. It maps 7 concrete attacker classes to their assumed capabilities, security guarantees, exact enforcement sites in the repository, and explicit non-goals.

> **Status:** `zeroweft` has **not** undergone an independent third-party cryptographic audit or FIPS 140-3 certification. All four workspace crates compile with `#![forbid(unsafe_code)]`.

## Trust Boundaries & Key Hierarchy

- **Node identity (`Identity`):** One Ed25519 signing keypair per node; its public key is the 32-byte `NodeId`. Static X25519 keys are derived via `derive_x25519_secret_from_ed25519` / `derive_x25519_public_from_ed25519`. Virtual IPs are derived deterministically via `derive_node_ipv4` (`100.64.0.0/10`) and `derive_node_ipv6` (`fd7a::/16`).
- **Admin trust anchor (`admin_pubkey`):** Ed25519 key signing `NodeCert`, `DelegationCert`, `SignedBlocklist`, paged `SignedRoster`, and epoch bundles. Two tiers: **small network (default quickstart)** — the admin *is* a node identity (the inviting node's own key signs; that node's compromise is admin compromise); **separate admin key (advanced)** — `zw init --separate-admin-key` keeps the admin private key offline, never on tunnel nodes, which carry only `admin_pubkey`.
- **Network secret (`network_secret`, `network_epoch`):** Optional 32-byte shared secret used to AEAD-seal `PeerAnnouncement` records and blind Nostr `d`/`t` tags. Revocation alone does not claw back discovery visibility: a revoked member keeps the old secret and can still open old-epoch announcements. **Epoch rotation** (`zw epoch rotate`) generates a fresh random secret, bumps the epoch, and distributes the admin-signed `ZWEPOCH1` bundle to non-revoked members only; members `zw epoch apply` and restart to switch discovery. Merely bumping the epoch number is not a rotation.
- **Per-peer ACLs:** Roster `acl_rules` are first-match `allow:`/`deny:` port filters. **An empty rule list is allow-all (the default)**; adding a first `allow:` rule switches that peer to allowlist mode (non-empty list, no match = deny). ACLs are a coarse filter, not a host firewall — do not read "has ACLs" as "default-deny".

## Attacker Class Matrix

### 1. Passive Network Observer (Harvest Now, Decrypt Later — HNDL)

- **Assumed capabilities:** Full passive capture of all UDP tunnel packets, STUN/DHT/Nostr traffic, and WebSocket relay frames indefinitely, plus a future cryptographically relevant quantum computer (CRQC).
- **Security guarantees:** Data-plane session keys are derived from a hybrid `X25519 + ML-KEM-768` handshake bound to static-static X25519 DH and the full handshake transcript (`suite_id || init_body || resp_body`). Breaking X25519 alone does not recover `send_key`/`recv_key`.
- **Exact code enforcement:**
  - `crates/zeroweft-core/src/crypto.rs`: `HybridSecrets`, `SessionKeys::derive` (`BLAKE3` derive_key `"zeroweft-v2-session-keys"`), `ChaCha20Poly1305` AEAD with 96-bit counter nonce (`counter_nonce`).
  - `crates/zeroweft-core/src/session.rs`: `SessionEngine::initiate_handshake_inner`, `handle_hs_init_at`, `handle_hs_resp`.
  - `crates/zeroweft-net/src/discovery.rs`: `seal_announcement_with_epoch`, `open_announcement_with_epoch`, `blinded_d_tag_with_epoch`.
- **Explicit non-goals / residual risks:** Packet sizes, inter-packet timing, burst patterns, and connection metadata (IP:port) are not obfuscated (no cover traffic or constant-rate padding).

### 2. Active On-Path MITM / Spoofing / Amplification Attacker

- **Assumed capabilities:** Can inject, drop, reorder, replay, or spoof source IPs of UDP datagrams between peers and flood handshake endpoints.
- **Security guarantees:**
  - Handshake messages are Ed25519-signed over domain-separated transcripts binding `suite_id` and recipient `NodeId`; unknown/invalid `MAC1` packets are silently dropped before asymmetric crypto.
  - Under load (`cookie_load_threshold`), `CookieGuard` issues stateless `CookieReply` (`0x04`) cookies bound to `(src_ip, receiver_index)`; initiators retry with `mac2`.
  - `HS_INIT` enforces a pre-signature monotonic nanosecond timestamp floor (`last_hs_ts`, persisted across restarts) and rejects far-future timestamps (`MAX_HS_FUTURE_SKEW_NS`).
  - Data frames use a 1024-packet sliding anti-replay window (1024-bit bitmap) checked before AEAD decryption and committed only after authentication succeeds.
  - Cryptokey routing enforces `allowed_ips` source-IP verification before writing decrypted L3 packets to TUN.
- **Exact code enforcement:**
  - `crates/zeroweft-core/src/crypto.rs`: `compute_mac1`, `verify_mac1`, `CookieGuard`, `compute_mac2`, `verify_mac2`, `init_signature_payload`, `resp_signature_payload`.
  - `crates/zeroweft-core/src/session.rs`: `SessionEngine::handle_hs_init_at`, `handle_hs_resp`, `receive_packet`.
  - `crates/zeroweft-core/src/replay.rs`: `ReplayWindow`.
  - `crates/zeroweft-net/src/tunnel/mod.rs`: `handle_tun_packet`, `apply_outcome`, `ip_chunk_rates`.
  - `crates/zeroweft-net/src/tunnel/handshake.rs`: `handle_handshake_chunk`, `handle_cookie_reply`.
  - `crates/zeroweft-net/src/peer.rs`: `PeerEntry::allows_ip`, `PeerTable::route_by_dst_ip`.
- **Explicit non-goals / residual risks:** Active attackers can still perform denial-of-service by dropping packets or saturating host network bandwidth.

### 3. Compromised / Malicious Blind WebSocket Relay or Peer-Relay

- **Assumed capabilities:** Full control over a `zw relay` server or a relaying peer (`enable_peer_relay = true`), including reading, dropping, reordering, delaying, duplicating, or injecting relay frames.
- **Security guarantees:**
  - Relays see only opaque inner zeroweft packets and cannot decrypt handshake secrets or L3 payloads (end-to-end PQ session runs between endpoints).
  - `0x06` `PeerRelay` envelopes enforce a strict 1-hop rule (nested `0x06` frames are dropped), per-sender packet/byte quotas (`MAX_RELAY_PACKETS_PER_PEER_PER_SEC`, `MAX_RELAY_BYTES_PER_PEER_PER_SEC`), and a 16-byte BLAKE3 keyed session MAC verified in constant time **before** quota accounting or forwarding.
- **Exact code enforcement:**
  - `crates/zeroweft-net/src/relay.rs`: `RelayServer`, `RelayClient`.
  - `crates/zeroweft-net/src/tunnel/relay_io.rs`: `handle_peer_relay_packet`, `send_relayed`, `allow_relay_forward`.
  - `crates/zeroweft-core/src/crypto.rs`: `SessionKeys::compute_peer_relay_tag`, `SessionKeys::verify_peer_relay_tag` (`"zeroweft-v2-peer-relay-auth"`).
  - `crates/zeroweft-core/src/wire.rs`: `PEER_RELAY_TAG_LEN`, `PEER_RELAY_HEADER_LEN`.
- **Explicit non-goals / residual risks:** A malicious relay can drop traffic, log endpoint IP/timing metadata, or observe peer communication graphs.

### 4. Compromised / Malicious Nostr Relay or Mainline DHT Node

- **Assumed capabilities:** Can store, censor, withhold, replay old records, or return forged/malicious candidate addresses (including SSRF targets like `127.0.0.1`, `0.0.0.0`, multicast, or broadcast).
- **Security guarantees:**
  - Every `PeerAnnouncement` is Ed25519-signed by the peer's `NodeId` (covering `version`, `timestamp`, `addrs`, and optional `can_relay` flag byte `0x01`).
  - When `network_secret` is configured, announcements are sealed inside `ChaCha20Poly1305` scoped to `network_epoch`, and Nostr `d`/`t` tags are blinded with `blake3::keyed_hash`.
  - Lookups enforce announcement freshness (`is_announcement_fresh`), monotonic timestamp ordering, and SSRF candidate filtering (`is_allowed_candidate`).
- **Exact code enforcement:**
  - `crates/zeroweft-net/src/discovery.rs`: `PeerAnnouncement::verify`, `seal_announcement_with_epoch`, `open_announcement_with_epoch`, `blinded_d_tag_with_epoch`, `NostrDiscovery`, `DhtDiscovery`, `MultiDiscovery`.
  - `crates/zeroweft-net/src/tunnel/maintenance.rs`: `is_allowed_candidate`, `handle_maint_event` (`MaintEvent::LookupResult`).
  - `crates/zeroweft-net/src/tunnel/mod.rs`: `is_announcement_fresh`.
- **Explicit non-goals / residual risks:** Discovery providers can still censor records (mitigated partially by `MultiDiscovery` across DHT + multiple Nostr relays) and observe publisher/requester source IPs.

#### `ZWRL1` Relay-List Discovery Threats & Mitigations

- **Replay / downgrade across restarts or admin hosts:** `SignedRelayList` enforces strictly monotonic `seq` (`seq > current_seq`) and checked `i64::try_from(seq)` for DHT BEP-44; `zw relay publish` performs a best-effort pre-publish lookup when `--seq` is omitted (taking `max(local_cache_seq, discovered_seq) + 1`), and fresh admin nodes (`relay_list_seq == 0`) run an initial lookup before auto-publishing.
- **Future-clock pinning DoS:** `open_relay_list_at` rejects records with `issued_at` more than `+300s` in the future (`MAX_RELAY_LIST_FUTURE_SKEW_SECS`).
- **Cross-network cache poisoning & temp-file races:** `RelayListCache` (`relay_list.json`) binds persisted entries to `BLAKE3(admin_pubkey || network_secret)` (`scope_id`) and saves atomically using a unique PID + counter temp file with `create_new(true)` and Unix mode `0600`.
- **Admin key exposure on tunnel nodes:** Offline admins publish or retire (`--retire`) relay lists with `zw relay publish --admin-key <path|->` (`Zeroizing` buffers, 1024-byte bounded stdin read); `zw up` never auto-publishes an empty `count = 0` list.
- **Silent publish drops:** `DhtDiscovery::publish_relay_list` and `NostrDiscovery::publish_relay_list` propagate errors, timeouts, and NIP-01 rejections; `Tunnel` records `last_relay_list_publish` only on success and retries transient failures after 60s.
- **Exact code enforcement:** `crates/zeroweft-core/src/relay_list.rs` (`open_relay_list_at`, `MAX_RELAY_LIST_FUTURE_SKEW_SECS`), `crates/zeroweft-net/src/cache.rs` (`RelayListCache`, `relay_cache_scope_id`), `crates/zeroweft-net/src/discovery.rs` (`publish_one_relay`, `aggregate_publish_results`), `crates/zeroweft-net/src/tunnel/maintenance.rs` (`maybe_sync_relay_list`), `crates/zw-cli/src/commands/runtime.rs` (`cmd_relay_publish`).

### 5. Revoked or Expired Member (Offline & Online Revocation)

- **Assumed capabilities:** Possesses a valid former `NodeId` and historical `NodeCert` or cached endpoint, and attempts to reconnect or remain connected after revocation or certificate expiry.
- **Security guarantees:**
  - `SignedBlocklist` uses monotonic `version` anti-rollback checking (`BlocklistState`); applying a newer blocklist immediately tears down active sessions and blocks future handshakes (even via cached endpoints).
  - `NodeCert::verify` enforces admin signature and expiry with symmetric `CLOCK_SKEW_ALLOWANCE_SECS` (`300s`); admin-issued cert lifetimes are capped at 90 days.
  - **Staleness fails closed:** if the newest verified blocklist is older than `max_blocklist_age` (default 7 days since `issued_at`), the node refuses **new** handshakes until a fresher signed blocklist arrives, rather than admitting peers against stale revocation data.
  - Epoch rotation (above) is what ends a revoked member's discovery visibility; the blocklist alone only stops handshakes.
  - `RosterVerifier` enforces admin signatures, completeness, duplicate rejection, and persisted monotonic `last_roster_version` anti-rollback.
- **Exact code enforcement:**
  - `crates/zeroweft-core/src/blocklist.rs`: `SignedBlocklist`, `BlocklistState`, `BlocklistGossipReassembler`.
  - `crates/zeroweft-core/src/cert.rs`: `NodeCert::verify`, `CLOCK_SKEW_ALLOWANCE_SECS`.
  - `crates/zeroweft-core/src/roster.rs`: `RosterVerifier`, `RosterGossipReassembler`.
  - `crates/zeroweft-net/src/tunnel/gossip.rs`: `gossip_blocklist`, `gossip_roster`, `handle_gossip_payload`.
  - `crates/zeroweft-net/src/peer.rs`: `PeerTable::revoke_peer`.
- **Explicit non-goals / residual risks:** Within the `max_blocklist_age` window, an isolated node that has not yet received a newer blocklist via file copy or gossip will continue trusting a revoked peer; past the window it fails closed for new handshakes instead (existing sessions are torn down when a newer blocklist is applied). **Operational burden of the advanced tier:** with `--separate-admin-key`, the admin must bring the offline key out and re-sign the blocklist at least every `max_blocklist_age` (default 7 days) even if nothing changed, or the whole network starts refusing new handshakes. Short revocation freshness and a truly offline admin key pull against each other; raising `max_blocklist_age` trades freshness for a lighter re-signing cadence.

### 6. Local Disk Attacker / Stolen `node.toml`

- **Assumed capabilities:** Unprivileged co-tenant user on a shared Unix host, or an attacker who obtains a copy of `node.toml`.
- **Security guarantees:**
  - *Protected (co-tenant OS user):* `zw-cli` writes `node.toml` with mode `0600` on Unix and refuses to load configs with group/other permission bits (`mode & 0o077 != 0`). Unix IPC socket is bound with mode `0600` and refuses to unlink non-socket files.
  - *Protected (memory/logs):* Secret types implement `ZeroizeOnDrop` / `Drop` zeroization and redacted `fmt::Debug` (`"<redacted>"`).
- **Exact code enforcement:**
  - `crates/zw-cli/src/config.rs`: `InterfaceConfig` (`Debug` + `Drop`), `DiscoveryConfig` (`Debug` + `Drop`), Unix `0600` check.
  - `crates/zeroweft-core/src/crypto.rs`: `Identity`, `CookieGuard`, `HybridSecrets`, `SessionKeys` (`ZeroizeOnDrop` + redacted `Debug`).
  - `crates/zeroweft-core/src/session.rs`: `PendingHandshake` (redacted `Debug`).
  - `crates/zeroweft-net/src/telemetry.rs`: `bind_ipc_listener`.
- **Explicit non-goals / residual risks:** A root attacker or anyone who steals `node.toml` plaintext gets that node's static Ed25519 private key and `network_secret`; recovery requires revoking the node via `SignedBlocklist` and rotating `network_epoch` / `network_secret`.

### 7. Rogue or Compromised `DelegationCert` Issuer

- **Assumed capabilities:** Obtains a `zw://e/...` enrollment URI or compromises the ephemeral enrollment key inside it.
- **Security guarantees:**
  - `DelegationCert` binds a pre-chosen display name and random 128-bit `delegation_id`, limits issuance to a short window (typically `ENROLL_TTL_SECS = 900` = 15 min, plus symmetric `300s` clock skew), and caps the resulting `NodeCert` lifetime at `MAX_DELEGATED_CERT_LIFETIME_SECS` (7 days).
  - First-claim-wins: claimant-signed `ZWCLAIM2` gossip (Ed25519 signature + timestamp, per-sender rate-limited) records the first claiming `NodeId` per `delegation_id` (persisted in `EndpointCache`, bounded to `MAX_ENROLL_CLAIMS = 256`); later conflicting claimants are rejected. Unsigned legacy `ZWCLAIM1` claims are rejected outright — upgrading past this change requires the whole network to move together, since old nodes' claims no longer count.
- **Exact code enforcement:**
  - `crates/zeroweft-core/src/cert.rs`: `DelegationCert::verify`, `NodeCert::verify_delegated`, `MAX_DELEGATED_CERT_LIFETIME_SECS`.
  - `crates/zeroweft-net/src/tunnel/gossip.rs`: `record_enroll_claim`, `gossip_enroll_claims`, `handle_gossip_payload`.
  - `crates/zeroweft-net/src/cache.rs`: `EndpointCache::record_enroll_claim`.
- **Explicit non-goals / residual risks:** A `zw://e/...` URI is a bearer credential during its issuance window; if intercepted before the legitimate user claims it, the interceptor can claim that single named slot until revoked by the admin. Compromise of the *admin private key* itself (in the default tier: compromise of the inviting node) is out of scope and requires rotating `admin_pubkey` out-of-band on every node.

## Exit Node Trust Boundary & Scope (IPv4-Only)

- **IPv4-only scope:** Opt-in exit-node routing and Linux NAT masquerading cover **IPv4 only**; public IPv6 client traffic currently bypasses the exit node and is rejected at exit servers.
- **Anti-pivot guards:** Exit clients accept return traffic from their configured exit peer only when the destination matches the client's own mesh IP(s) (blocking reverse-pivots to client LAN/loopback/metadata); exit servers (`advertise_exit_node = true`) forward only to their own mesh IP(s) or strictly public IPv4 destinations (blocking RFC1918 LAN, loopback, link-local/cloud metadata `169.254.169.254`, and other peers' CGNAT IPs).
- **Fail-closed routing:** Linux exit clients use `fwmark 0x5A570` / table `51877` with `suppress_prefixlength 0` and refuse to start if `SO_MARK` or policy-route installation fails; macOS exit clients require a static exit endpoint IP before installing split default routes; configured relay/discovery hosts are pinned as `/32` routes via the original gateway.
- **Roster invariant:** Remote Roster v2 gossip continues to reject default and split-default prefixes (`prefix_len < 2`, including `0.0.0.0/0`, `0.0.0.0/1`, `128.0.0.0/1`, `::/0`, `::/1`, `8000::/1`).
