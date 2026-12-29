# zeroweft Wire & Cryptographic Specification (v2)

All multi-byte integers are encoded in **big-endian (network byte order)**.

## 1. Identity & Deterministic Virtual Addressing

Each node holds a single 32-byte Ed25519 signing seed:

- **`NodeID` (32 B):** Ed25519 verifying key bytes.
- **Static X25519 secret (32 B):** `signing_key.to_scalar_bytes()`.
- **Static X25519 public (32 B):** `verifying_key.to_montgomery().to_bytes()`.
- **Deterministic IPv4 (`100.64.0.0/10`):** `d = BLAKE3("zeroweft-v1-ipv4" || node_id)` -> `100.(64 + (d[0] & 0x3f)).d[1].clamp(d[2], 1..=254)`.
- **Deterministic IPv6 (`fd7a::/16`):** `d = BLAKE3("zeroweft-v1-ipv6" || node_id)` -> `fd7a || d[0..14]`.

## 2. Top-Level UDP Framing

| Type Byte | Name | Purpose |
| --- | --- | --- |
| `0x01` | `HandshakeChunk` | Fragmented handshake message (`<= 1000 B` payload) |
| `0x02` | `DataFrame` | Encrypted L3 IP packet (1:1, no chunking) |
| `0x03` | `Keepalive` | AEAD-authenticated session liveness probe (`29 B`: `13 B` header + `16 B` tag) |
| `0x04` | `CookieReply` | Stateless DoS cookie reply |
| `0x05` | `BlocklistGossip` | Encrypted signed blocklist / `ZWCLAIM1` gossip |
| `0x06` | `PeerRelay` | Authenticated 1-hop blind peer-to-peer relay envelope (`49 B` header: `type + node_id + 16 B session MAC`) |
| `0x07` | `CertPresent` | NodeCert (+ optional `DelegationCert`) presentation before `HS_INIT` |

### `HandshakeChunk` (`0x01`)

```text
Offset  Size      Field
0       1         packet_type = 0x01
1       2         msg_id (u16 BE)
3       1         idx (u8, 0-based)
4       1         total (u8)
5       1..=1000  payload
```

## 3. Logical Handshake Messages (reassembled)

### `HS_INIT` (`msg_type = 0x01`, Wire v2, total = `1390 B`)

Split into 2 UDP datagrams: `1005 B` + `395 B`.

```text
Offset  Size   Field
0       1      msg_type = 0x01
1       1      suite_id (0x01 = X25519 + ML-KEM-768 + Ed25519; 0x02 reserved for ML-DSA)
2       4      sender_index (u32 BE)
6       32     initiator_node_id (Ed25519 pubkey)
38      32     initiator_static_x25519
70      32     ephemeral_x25519
102     1184   mlkem_ek (ML-KEM-768 / FIPS 203 encapsulation key)
1286    8      timestamp_ns (u64 BE, Unix nanoseconds, strictly monotonic per peer like TAI64N)
1294    64     signature (Ed25519 by initiator)
1358    16     mac1 (BLAKE3 keyed MAC under responder NodeID)
1374    16     mac2 (all-zero or BLAKE3_keyed(cookie, HS_INIT[0..1374])[0..16])
```

- **Signature payload:** `BLAKE3("zeroweft-v2-hs-init-sig" || suite_id || responder_node_id || HS_INIT[0..1294])`.
  Binds `suite_id`, both static `NodeID`s, `sender_index`, `ephemeral_x25519`, `mlkem_ek`, and `timestamp_ns` to prevent downgrade attacks.
- **MAC1:** `BLAKE3_keyed(key = BLAKE3("zeroweft-v1-mac1" || responder_node_id), msg = HS_INIT[0..1358])[0..16]`.
- **MAC2:** All-zero when no stateless cookie is held; otherwise `BLAKE3_keyed(cookie || [0u8; 16], msg = HS_INIT[0..1374])[0..16]`.
- **Stateless `CookieReply` (`0x04`, `37 B`) retry flow:** Under handshake load (`reassemblers.len() >= cookie_load_threshold`, default `64`), the responder verifies `mac1` first and checks `mac2` against a rotating-secret cookie bound to `(src_ip, sender_index)`. If `mac2` is absent or invalid, it replies with `CookieReply = [0x04][receiver_index: 4 B][cookie: 16 B][mac2: 16 B]` (`mac2 = BLAKE3_keyed(cookie, HS_INIT.mac1)`) before running `Ed25519` or `ML-KEM-768`. The initiator stores the cookie (TTL `120s`) and immediately retries `HS_INIT` reusing `receiver_index` with a valid `mac2`.
- **Replay protection:** After MAC1, optional MAC2, and peer identity checks pass, the responder rejects `timestamp_ns <= last_hs_ts` before Ed25519 verification, and updates `last_hs_ts = timestamp_ns` only after Ed25519 verification succeeds.

### `HS_RESP` (`msg_type = 0x02`, total = `1241 B`)

Split into 2 UDP datagrams: `1005 B` + `246 B`.

```text
Offset  Size   Field
0       1      msg_type = 0x02
1       4      sender_index (u32 BE)
5       4      receiver_index (u32 BE, initiator's sender_index)
9       32     responder_node_id (Ed25519 pubkey)
41      32     ephemeral_x25519
73      1088   mlkem_ct (ML-KEM-768 / FIPS 203 ciphertext)
1161    64     signature (Ed25519 by responder)
1225    16     mac1 (BLAKE3 keyed MAC under initiator NodeID)
```

- **Signature payload:** `BLAKE3("zeroweft-v2-hs-resp-sig" || suite_id || HS_INIT[0..1374] || HS_RESP[0..1161])`.
  Binds `suite_id` and the full `HS_INIT` (up to and including `mac1`, excluding `mac2`) and `HS_RESP` transcript.
- **MAC1:** `BLAKE3_keyed(key = BLAKE3("zeroweft-v1-mac1" || initiator_node_id), msg = HS_RESP[0..1225])[0..16]`.

### Session Key KDF

```text
okm[0..64] = BLAKE3_derive_key(
    context = "zeroweft-v2-session-keys",
    input   = suite_id         (1 B)
           || x25519_ephemeral (32 B)
           || x25519_static    (32 B)
           || mlkem_shared     (32 B)
           || HS_INIT[0..1374]
           || HS_RESP[0..1225]
)
initiator_to_responder_key = okm[0..32]
responder_to_initiator_key = okm[32..64]
```

All shared secrets and intermediate `okm` buffers are wiped via `zeroize`.

## 4. Data Plane

### `DataFrame` (`0x02`, overhead = `29 B`)

```text
Offset  Size   Field
0       1      packet_type = 0x02
1       4      receiver_index (u32 BE)
5       8      counter (u64 BE)
13      N+16   ChaCha20Poly1305 ciphertext + 16 B tag
```

- **Nonce (12 B):** `[0, 0, 0, 0] || counter.to_be_bytes()`.
- **AAD (13 B):** `DataFrame[0..13]`.
- **Anti-replay:** 64-bit sliding window; `check(counter)` runs before AEAD verify and `accept(counter)` commits only after authentication succeeds.

### `Keepalive` (`0x03`, total = `29 B`)

Encrypted empty-payload frame using the same nonce, AAD, and 64-bit sliding anti-replay window as `DataFrame` (`0x02`). Unauthenticated or replayed keepalives are silently dropped.

```text
Offset  Size   Field
0       1      packet_type = 0x03
1       4      receiver_index (u32 BE)
5       8      counter (u64 BE)
13      16     ChaCha20Poly1305 tag over empty plaintext (AAD = bytes [0..13])
```

### Session Expiry After Rekey

After an in-band rekey installs a fresh `current` session slot, the retired `previous` session slot remains decryptable only for `PREVIOUS_SESSION_LIFETIME_MS = 180_000` (180 seconds) to accommodate in-flight packets, then is evicted and zeroized.

### Blind Relay Authentication (`zeroweft-relay-auth-v1`)

Clients connecting to `zw relay` over WebSocket must complete an Ed25519 challenge-response before any frames are switched:

1. Server sends a random 32-byte binary nonce.
2. Client replies with `[node_id: 32 B][ed25519_sig: 64 B]` (`96 B`), signing `"zeroweft-relay-auth-v1" || nonce`.
3. Server verifies the signature, enforces `MAX_RELAY_CLIENTS = 512` concurrent clients and `MAX_RELAY_FRAME_BYTES = 2048` per forwarded frame payload, and switches opaque `[node_id: 32 B][packet]` frames using bounded non-blocking queues.

## 5. `SignedBlocklist`

```text
Offset  Size     Field
0       8        version (u64 BE, strictly monotonic)
8       8        issued_at (u64 BE, Unix seconds)
16      4        count (u32 BE, <= 4096)
20      32*count revoked_nodes (NodeID[])
end-64  64       signature (Ed25519 by admin)
```

- **Signature payload:** `"zeroweft-v1-blocklist" || version || issued_at || count || revoked_nodes...`.

## 6. `PeerAnnouncement` & Encrypted Envelope

```text
Offset  Size    Field
0       1       version = 1
1       8       timestamp (u64 BE, Unix seconds)
9       1       addr_count (0..=8)
10      var     addr entries: family (4|6) || ip (4 B | 16 B) || port (2 B BE)
opt     0|1     optional trailing flags byte (omitted when 0 for v0.3.2 compatibility; bit `0x01` = `can_relay`)
end-64  64      signature (Ed25519 over "zeroweft-v1-announce" || preceding bytes)
```

- Plain worst-case (8 IPv6 addresses + flags byte): `227 B`.
- Encrypted envelope (when `network_secret` is configured):
  `[0x5A, 0x57] || nonce (12 B) || ChaCha20Poly1305(key = BLAKE3_derive_key("zeroweft-announce-aead-v1", network_secret), aad = [0x5A, 0x57], msg = PeerAnnouncement)`.
  Worst-case size: `256 B` (well under BEP 44's `1000 B` cap).
- Nostr `d`/`t` blinded tag (when `network_secret` is set):
  `hex(BLAKE3_keyed(network_secret, node_id)[0..16])` (32 hex chars).

## 7. `CertPresent` (`0x07`), `DelegationCert`, and `ZWCLAIM1`

### `CertPresent` (`0x07`)

Sent immediately ahead of `HS_INIT` when a node holds a `NodeCert`. Receivers rate-limit `0x07` per source IP before any Ed25519 verification and cache verified certificates briefly to dynamically admit unknown peers (up to `MAX_DYNAMIC_PEERS = 256`, with both derived IPv4 and IPv6 `allowed_ips`).

```text
Offset  Size      Field
0       1         packet_type = 0x07
1       2         cert_len (u16 BE)
3       cert_len  encoded NodeCert
end     0..var    optional encoded DelegationCert
```

### `DelegationCert`

Admin-signed short-lived delegation authorizing an ephemeral enrollment key to issue a single named `NodeCert` (typically 15-minute issuance window, `NodeCert` lifetime bounded to `MAX_DELEGATED_CERT_LIFETIME_SECS = 7 days` from `delegation.issued_at`).

```text
Offset  Size      Field
0       16        id (random 128-bit claim ID)
16      32        enroll_pubkey (Ed25519 pubkey)
48      1         name_len (<= 32)
49      name_len  UTF-8 name
off     8         issued_at (u64 BE, Unix seconds)
off+8   8         expires_at (u64 BE, Unix seconds)
off+16  64        admin_sig (Ed25519 over "zeroweft-v1-enroll-delegation" || preceding bytes)
```

### `ZWCLAIM1` First-Claim Gossip

Carried inside `BlocklistGossip` (`0x05`) over both direct UDP and relay paths (bounded to `MAX_ENROLL_CLAIMS = 256` entries, FIFO eviction):

```text
Offset  Size  Field
0       8     magic = "ZWCLAIM1"
8       16    delegation_id
24      32    claimant_node_id
```

On first sighting of `delegation_id`, peers record `(delegation_id -> claimant_node_id)`. On a conflicting claim for an already-recorded `delegation_id`, a peer revokes `claimant_node_id` **only** if that peer was dynamically admitted under that exact `delegation_id`.

### Compact Enrollment URI (`zw://e/<base64url>`)

Encodes the delegation and bootstrap parameters in URL-safe unpadded Base64 (minimum `191 B` before `name`):

```text
Offset  Size      Field
0       32        admin_node_id (Ed25519 pubkey)
32      32        network_secret
64      4         network_epoch (u32 BE)
68      32        enroll_secret_key (ephemeral Ed25519 seed)
100     16        delegation_id (random 128-bit claim ID)
116     8         issued_at (u64 BE, Unix seconds)
124     2         ttl_secs (u16 BE, non-zero; typically 900s)
126     1         name_len (<= 32)
127     name_len  UTF-8 name
off     64        admin_sig (Ed25519 over "zeroweft-v1-enroll-delegation" || DelegationCert fields)
```

## 8. `PeerRelay` (`0x06`) Session Authentication

Every `0x06` envelope carries a 16-byte BLAKE3 keyed MAC authenticating the sender to the relay peer (and re-tagged by the relay peer to the destination) using the established directional session key (`send_key` on transmit, `recv_key` on receive, checking both `current` and `previous` session slots for zero-drop rekeying):

```text
Offset  Size  Field
0       1     packet_type = 0x06
1       32    peer_node_id (dst_node_id sender->relay; src_node_id relay->dst)
33      16    auth_tag = BLAKE3_keyed(session_key, "zeroweft-v2-peer-relay-auth" || peer_node_id || inner)[0..16]
49      var   inner zeroweft packet (must NOT be 0x06; 1-hop rule)
```

Relays verify `auth_tag` in constant time **before** forwarding quota accounting, forwarding, or local delivery. Packets failing verification or sent from spoofed UDP source addresses are dropped silently.

## 9. Extended Signed Roster (`RosterPage` v2, `type = 3`)

Pages whose entries all have empty `advertised_routes` and `acl_rules` continue to use `type = 2` (byte-for-byte compatible with v0.3.x). When any entry on a page carries routes or ACL rules, the page uses `type = 3` (still strictly `<= 950 B` per page for BEP 44):

```text
Entry (type = 3):
  node_id (32 B) || name_len (1 B) || name (utf8)
  route_count (1 B, <= 8) || [len (1 B, <= 64) || cidr_utf8]*
  acl_count   (1 B, <= 8) || [len (1 B, <= 64) || rule_utf8]*
```

Peers only install `advertised_routes` when `accept_routes = true` (default `false`), and always reject default (`0.0.0.0/0`, `::/0`), loopback, link-local, multicast, unspecified, and broadcast prefixes.
