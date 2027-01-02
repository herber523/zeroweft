# zeroweft Wire & Cryptographic Specification (v2)

All multi-byte integers are encoded in **big-endian (network byte order)**.

## 1. Identity & Deterministic Virtual Addressing

Each node holds a single 32-byte Ed25519 signing seed:

- **`NodeID` (32 B):** Ed25519 verifying key bytes.
- **Static X25519 secret (32 B):** `signing_key.to_scalar_bytes()`.
- **Static X25519 public (32 B):** `verifying_key.to_montgomery().to_bytes()`.
- **Deterministic IPv4 (`100.64.0.0/10`):** `d = BLAKE3("zeroweft-v1-ipv4" || node_id)` -> `100.(64 + (d[0] & 0x3f)).d[1].clamp(d[2], 1..=254)`.
- **Deterministic IPv6 (`fd7a::/16`):** `d = BLAKE3("zeroweft-v1-ipv6" || node_id)` -> `fd7a || d[0..14]`.

**Identity signatures are Ed25519 only.** Suite `0x01` is
`X25519 + ML-KEM-768 + Ed25519`: session *confidentiality* is hybrid
classical/post-quantum (a future quantum adversary who recorded traffic still
faces ML-KEM-768), but *authentication* — handshake signatures, `NodeCert`s,
blocklists, rosters, epoch bundles — is Ed25519 and is **not** post-quantum.
A future quantum adversary able to break Ed25519 could impersonate nodes and
forge admin-signed objects in future interactions, even though it could not
decrypt previously recorded sessions. Suite `0x02` is reserved for an ML-DSA
identity suite; it is not implemented, and receivers MUST reject unknown
`suite_id` values rather than fall back. Migrating identities to ML-DSA is not
a drop-in change: `NodeID` is currently exactly a 32-byte Ed25519 public key,
and ML-DSA public keys/signatures are much larger.

**X25519-from-Ed25519 conversion trade-off.** Deriving the static X25519 key
from the Ed25519 seed (birational Edwards↔Montgomery map, clamped scalar via
`to_scalar_bytes()`) means one secret to back up and a static DH key that any
peer can derive from the `NodeID` alone. The cost: the signing key and the
static DH key cannot be rotated independently, compromise of the single seed
compromises both, and security rests on the cross-protocol use of one key
pair for signing and Diffie-Hellman. Session confidentiality does not rest on
the static key alone — every handshake also mixes ephemeral X25519 and
ML-KEM-768 — but operators who need independent key lifecycles should treat
this as a known limitation of the current identity format.

## 2. Top-Level UDP Framing

| Type Byte | Name | Purpose |
| --- | --- | --- |
| `0x01` | `HandshakeChunk` | Fragmented handshake message (`<= 1000 B` payload) |
| `0x02` | `DataFrame` | Encrypted L3 IP packet (1:1, no chunking) |
| `0x03` | `Keepalive` | AEAD-authenticated session liveness probe (`29 B`: `13 B` header + `16 B` tag) |
| `0x04` | `CookieReply` | Stateless DoS cookie reply |
| `0x05` | `BlocklistGossip` | Encrypted gossip: signed blocklist / roster / `ZWCLAIM2` / `ZWEPOCH1` |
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
- **Anti-replay:** 1024-packet sliding window (1024-bit bitmap). A counter
  greater than the highest seen shifts the window; a counter within the window
  is accepted only if its bit is unset; a counter `>= 1024` behind the highest
  seen is rejected as too old. `check(counter)` runs before AEAD verify and
  `accept(counter)` commits only after authentication succeeds, so forged
  packets cannot shift the window. The window is per session slot and per
  direction; `DataFrame`, `Keepalive`, and `BlocklistGossip` frames encrypted
  under the same directional key share one counter space and one window.

### `Keepalive` (`0x03`, total = `29 B`)

Encrypted empty-payload frame using the same nonce, AAD, and 1024-packet sliding anti-replay window as `DataFrame` (`0x02`). Unauthenticated or replayed keepalives are silently dropped.

```text
Offset  Size   Field
0       1      packet_type = 0x03
1       4      receiver_index (u32 BE)
5       8      counter (u64 BE)
13      16     ChaCha20Poly1305 tag over empty plaintext (AAD = bytes [0..13])
```

### Rekeying & Counter Limits

Sessions are rekeyed in-band with a fresh hybrid handshake (fresh ephemeral
X25519 and ML-KEM-768 secrets; the old keys are never reused to derive the
new ones):

- **Periodic rekey:** a node MUST initiate a rekey at least every `120s` for
  as long as the session is established, regardless of traffic volume.
- **Counter ceiling:** the send counter is the ChaCha20Poly1305 nonce, so a
  `(key, counter)` pair MUST never repeat. A node MUST initiate a rekey
  before its send counter reaches `2^32` frames under one directional key
  (counting `DataFrame`, `Keepalive`, and `BlocklistGossip` frames alike),
  and MUST NOT let the counter wrap or reset under the same keys. If a rekey
  has not completed before the ceiling, the node stops sending on the old key
  rather than reuse a nonce. Receivers MAY reject counters `>= 2^32` for a
  session slot, since a compliant sender never produces them. The 120s timer
  normally fires long before the counter ceiling; the ceiling is a backstop
  for very high packet rates and for peers that fail to rekey on schedule.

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
- **Anti-rollback:** a node applies a blocklist only if `version` is strictly
  greater than the version it already holds.
- **Staleness (`max_blocklist_age`, default 7 days):** revocation information
  ages. If the newest verified blocklist a node holds has
  `now - issued_at > max_blocklist_age` (default `7 days`), the node MUST
  refuse **new** handshakes until a fresher signed blocklist is applied —
  fail closed rather than admit peers against week-old revocation data.
  Already-established sessions are not torn down by staleness alone (a newer
  blocklist naming the peer still tears them down immediately). Operators who
  raise `max_blocklist_age` are explicitly trading revocation freshness for
  availability; the admin should re-issue the blocklist (bumping `version`
  and `issued_at`) well before the limit even when nothing was revoked.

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

**Who can see announcements.** `network_secret` is the current epoch key
(see §10): every member holding it can decrypt every member's announcement,
so **members can see each other's endpoints** (candidate IP/port pairs).
Outsiders without the secret see only the sealed blob and the blinded tag;
discovery infrastructure (DHT nodes, Nostr relays, STUN servers) additionally
sees connection metadata such as source IP/port and timing. An invite URI
embeds the current `network_secret`, so an invite is a bootstrap credential
for the current epoch, not just a one-time join ticket: anyone holding it can
open current announcements until the epoch is rotated. Revoking a member
(blocklist/roster removal) does **not** claw back this visibility — the
revoked member keeps the old secret, can still open announcements published
under it, and may have cached endpoints. Cutting a revoked member off from
discovery requires an epoch rotation (§10) plus restart; the blocklist is
still what stops handshakes from endpoints they already know.

## 7. `CertPresent` (`0x07`), `NodeCert`, `DelegationCert`, and `ZWCLAIM2`

### `CertPresent` (`0x07`)

Sent immediately ahead of `HS_INIT` when a node holds a `NodeCert`. Receivers rate-limit `0x07` per source IP before any Ed25519 verification and cache verified certificates briefly to dynamically admit unknown peers (up to `MAX_DYNAMIC_PEERS = 256`, with both derived IPv4 and IPv6 `allowed_ips`). Admission is completed only by cryptographic proof-of-possession in the following `HS_INIT`; presenting a certificate alone admits nobody.

**Dynamic-admission IPv4 collision check.** Derived IPv4 addresses come from
a ~4.2M-address space (`100.64.0.0/10` with host edges clamped), so two
different `NodeID`s can derive the same IPv4 — by chance, or by an attacker
grinding a keypair whose address collides with a victim's. Before dynamically
admitting a peer, a node MUST check the candidate's derived IPv4 against its
own address, all configured peers, and all already-admitted dynamic peers.
On collision with a *different* `NodeID`, the candidate is rejected (and the
event logged); the existing peer's routing/`allowed_ips` entry is never
overwritten. Re-admission of the same `NodeID` is idempotent. A rejected
member needs a fresh identity (and certificate) with a non-colliding address.

```text
Offset  Size      Field
0       1         packet_type = 0x07
1       2         cert_len (u16 BE)
3       cert_len  encoded NodeCert
end     0..var    optional encoded DelegationCert
```

### `NodeCert` (binary format, version 1)

Admin-signed binding of a `NodeID` to a display name and validity window.
Total length is `114 + name_len` bytes:

```text
Offset    Size      Field
0         1         version = 1
1         32        node_id (Ed25519 pubkey)
33        1         name_len (<= 32)
34        name_len  name (UTF-8)
34+name   8         issued_at (u64 BE, Unix seconds)
42+name   8         expires_at (u64 BE, Unix seconds)
50+name   64        admin_sig (Ed25519, see below)
```

- **Signature payload:** `"zeroweft-v1-node-cert" || NodeCert[0..50+name_len]`
  (domain string followed by every field before `admin_sig`).
- **Validity:** `expires_at > issued_at`, and the lifetime
  `expires_at - issued_at` MUST NOT exceed **90 days**; verifiers reject
  longer-lived certificates even if the admin signature is valid. Delegated
  certificates (§ below) are stricter: at most 7 days from
  `delegation.issued_at`.
- **Clock skew:** verification allows 300s of skew symmetrically —
  `issued_at` may be up to 300s in the future and the certificate is honoured
  until 300s past `expires_at` — because there is no trusted time source.
  This allowance does not extend the 90-day lifetime cap, which is computed
  from the certificate's own timestamps.
- Decoders reject unknown `version`, `name_len > 32`, non-UTF-8 names, and
  any total length other than `114 + name_len`.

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

### `ZWCLAIM2` First-Claim Gossip

Carried inside `BlocklistGossip` (`0x05`) over both direct UDP and relay paths (bounded to `MAX_ENROLL_CLAIMS = 256` entries, FIFO eviction). Total length is `128 B`:

```text
Offset  Size  Field
0       8     magic = "ZWCLAIM2"
8       16    delegation_id
24      32    claimant_node_id
56      8     timestamp (u64 BE, Unix seconds)
64      64    signature (Ed25519 by claimant_node_id, see below)
```

- **Signature payload:** `"zeroweft-v1-enroll-claim" || delegation_id || claimant_node_id || timestamp_be`.
  The claimant signs its own claim, so a gossiping peer cannot frame a third
  party as the claimant of a delegation it never used; receivers MUST verify
  the signature against `claimant_node_id` before recording anything, and
  MUST reject claims whose `timestamp` is implausibly far in the future
  (beyond the 300s clock-skew allowance used for certificates).
- **Legacy `ZWCLAIM1` claims are rejected outright** — not recorded, not
  acted on. The unsigned v1 format let any member attribute a claim to any
  `NodeID`; there is no compatibility path.
- **Per-sender rate limit:** receivers rate-limit claim gossip per
  authenticated sending peer (the session peer relaying the `0x05` frame, not
  the `claimant_node_id` field) and drop excess claims silently, so one
  member cannot flood the bounded claim registry or force unbounded Ed25519
  verifications. The rate limit is checked before signature verification.
- On first sighting of a valid claim for `delegation_id`, peers record
  `(delegation_id -> claimant_node_id)`. A repeat of the same claim by the
  same claimant is idempotent. On a conflicting claim for an
  already-recorded `delegation_id`, a peer revokes the later
  `claimant_node_id` **only** if that peer was dynamically admitted under that
  exact `delegation_id`. A claim by itself never admits anyone; admission
  still requires a valid certificate chain plus proof-of-possession in
  `HS_INIT`.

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
off+64  2         relay_url_len (u16 BE, optional trailer)
off+66  var       relay_url (UTF-8 `ws://`/`wss://`, <= 512 B, optional trailer)
```

The optional relay trailer carries the admin's blind-relay URL (the same
value as the admin's `[discovery] relay_url`) so an enrolling node — in
particular a phone behind CGNAT — gets a relay fallback from the invite
itself instead of needing manual config. It is not covered by `admin_sig`
(it is a reachability hint, not an authorization; the relay itself is
blind and authenticated per §7). Blobs without the trailer decode with no
relay URL; decoders predating the trailer reject blobs that carry it, so
issuers only attach it when a relay is configured.

The embedded `network_secret` is the current epoch key (§6, §10): the URI is
a bearer credential for both the 15-minute delegation window *and* discovery
visibility under the current epoch. Rotating the epoch is the only way to
take that visibility back.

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

### ACL rule grammar (`acl_rules`)

Each rule is a single string, evaluated against decapsulated inbound L3
packets from that peer:

```text
rule     = action ":" selector
action   = "allow" | "deny"
selector = "tcp:" port | "udp:" port | "icmp" | "any"
port     = decimal 1..=65535 (destination port; no ranges, no wildcards)
```

Examples: `allow:tcp:22`, `deny:udp:53`, `allow:icmp`, `deny:any`.
`icmp` matches ICMP and ICMPv6 of any type; `any` matches every protocol and
port (and is the only selector that matches packets that cannot be
classified further, such as non-first fragments).

- **First match wins:** rules are evaluated in listed order; the first rule
  whose selector matches decides. Put specific `allow:` rules before a final
  `deny:any` to build an allowlist.
- **Empty rule list means allow-all** (the default): a peer with no
  `acl_rules` may send anything the tunnel routing accepts.
- A **non-empty** list with no matching rule denies the packet (implicit
  deny at the end), so adding a first `allow:` rule switches that peer to
  allowlist mode.
- An unparseable rule invalidates the containing roster entry / config load;
  rules are never silently ignored in a way that widens access.

## 10. Admin Tiers & Epoch Rotation (`ZWEPOCH1`)

### Admin key tiers

The admin Ed25519 key signs `NodeCert`s, `DelegationCert`s, blocklists,
rosters, and epoch bundles. Two deployment tiers are supported:

- **Small network (default quickstart):** the admin *is* a node identity —
  the inviting node's own Ed25519 key is the admin key, and members configure
  `admin_pubkey` to that node's `NodeID`. Zero extra key management, but
  compromise of that node is compromise of the admin: the attacker can admit,
  revoke, and rotate. Appropriate for small, mutually trusting groups.
- **Separate admin key (advanced):** `zw init --separate-admin-key` generates
  a distinct admin keypair. The admin private key is kept offline (never in a
  tunnel node's `node.toml`); nodes carry only `admin_pubkey`. Losing the
  offline admin key means no new admissions, revocations, or rotations until
  every node replaces `admin_pubkey` out-of-band.

### Epoch rotation

`network_epoch` (u32) and `network_secret` together form the discovery epoch:
announcement encryption keys and blinded tags derive from them (§6). Merely
bumping the epoch number is **not** a rotation. A real rotation is:

1. The admin runs `zw epoch rotate`: it generates a fresh random 32-byte
   `network_secret`, increments `network_epoch` by one, and signs a
   `SignedEpochKey` bundle. An epoch number MUST never be reused with a
   different secret, and a secret MUST never be reused across epochs.
2. The bundle is distributed to **non-revoked members only**, gossiped as
   `ZWEPOCH1` inside encrypted `BlocklistGossip` (`0x05`) sessions. Senders
   MUST NOT gossip it to blocklisted/revoked peers. (The gossip channel is
   AEAD-encrypted per session, so the new secret is never exposed to
   outsiders or relays; the admin signature is what authorizes it.)
3. Each member runs `zw epoch apply` to verify the bundle and write the new
   `network_secret`/`network_epoch` into its config (preserving `0600`
   permissions). The discovery switch takes effect on **restart**, not live:
   until restart the node still announces and searches under the old epoch.
4. Once members have restarted on the new epoch, announcements under the old
   secret are dead: a revoked member holding only the old secret can no
   longer find or open current announcements. Members who missed the bundle
   cannot discover the network after cutover and need the bundle (or a fresh
   invite) out-of-band.

`SignedEpochKey` bundle (`116 B`):

```text
Offset  Size  Field
0       8     magic = "ZWEPOCH1"
8       4     network_epoch (u32 BE, strictly greater than current)
12      32    network_secret (fresh random epoch key)
44      8     issued_at (u64 BE, Unix seconds)
52      64    admin_sig (Ed25519, see below)
```

- **Signature payload:** `"zeroweft-v1-epoch-key" || network_epoch_be || network_secret || issued_at_be`.
- `zw epoch apply` MUST verify `admin_sig` against the configured
  `admin_pubkey`, MUST reject `network_epoch <= current_epoch`
  (anti-rollback; a same-epoch bundle with a different secret is likewise
  rejected), and MUST reject implausibly future-dated bundles (beyond the
  300s clock-skew allowance).
- Rotation cuts *discovery* visibility. It does not replace the blocklist:
  a revoked member who cached endpoints can still attempt handshakes, and
  only the signed blocklist (plus tearing down live sessions) stops those.
  Revoke first, then rotate, then restart members onto the new epoch.

## 11. Opt-In Exit Node Routing & Anti-Pivot Invariants (IPv4-Only)

- **Explicit local opt-in only:** Remote Roster v2 gossip MUST still reject
  default and split-default prefixes (`prefix_len < 2`, including
  `0.0.0.0/0`, `0.0.0.0/1`, `128.0.0.0/1`, `::/0`, `::/1`, `8000::/1`).
  Default public-IPv4 fallback routing applies only to the locally configured
  `exit_node` peer (`PeerTable::route_by_dst_ip` and `TxFastTable::lookup`).
- **IPv4-only scope:** Only globally routable IPv4 addresses
  (`is_public_ipv4`) participate in exit routing and Linux NAT masquerading;
  public IPv6 traffic bypasses the exit node on clients and is rejected by
  exit servers.
- **Bidirectional anti-pivot (`allow_inbound_packet`):**
  - *Exit client (`is_exit_peer = true`):* public IPv4 source IPs are
    accepted only when the destination matches `local_allowed_dst` (the
    client's own mesh IP(s)), blocking reverse-pivots to client LAN,
    loopback, or link-local/metadata addresses.
  - *Exit server (`advertise_exit_node = true`):* source IPs remain strictly
    anti-spoofed against peer `allowed_ips`, and destinations MUST match
    either `local_allowed_dst` (server's own mesh IP(s)) or
    `is_public_ipv4(dst)`. RFC1918 LAN, loopback, link-local/metadata
    (`169.254.169.254`), other peers' CGNAT IPs, and public IPv6 are dropped.
  - Peer ACL rules remain enforced on both sides.
- **Fail-closed OS routes:** Linux exit clients use `fwmark 0x5A570` / table
  `51877` with `table main suppress_prefixlength 0`, pin the exit endpoint and
  startup-resolved relay/Nostr IPv4 hosts as `/32` routes in `main`, and
  abort startup if `SO_MARK`, default-gateway lookup, or route installation
  fails. macOS requires a static exit endpoint IP before installing
  `0.0.0.0/1` and `128.0.0.0/1`. Any partial routes, NAT rules, or
  `net.ipv4.ip_forward` changes (only when changed from `0`) are rolled back
  on failure and cleaned up on `Drop`.

## 12. `ZWRL1` Admin-Signed, AEAD-Encrypted Relay List Discovery

To support multi-relay failover and zero-config relay updates without leaking
private relay addresses to public discovery infrastructure, the admin MAY
publish a `SignedRelayList` over both Mainline DHT (BEP-44 mutable item) and
Nostr (kind `30078` replaceable event):

```text
Inner plaintext:
  b"ZWRL1" (5 B) || seq (u64 BE) || issued_at (u64 BE) || count (u8, 0..=4)
  || (url_len: u16 BE || url_utf8)* || admin_sig (64 B Ed25519)

Outer sealed envelope (<= 950 B):
  b"ZWRL1" (5 B) || nonce (12 B) || ChaCha20Poly1305(key, nonce, aad=b"ZWRL1", inner)
```

- **AEAD key:** `BLAKE3_derive_key("zeroweft-v1-relay-list-aead", network_secret)`.
- **Signature payload:** `b"zeroweft-v1-relay-list" || seq || issued_at || count || (len || url)*`.
- **Dual-transport keys:**
  - *Mainline DHT:* admin Ed25519 public key with dedicated salt `b"zwrl1"`.
  - *Nostr (TCP/443 fallback):* kind `30078` replaceable event with blinded
    `d`/`t` tag `hex(BLAKE3(b"zwrl1" || admin_id || network_secret)[0..16])`.
- **Fail-closed & anti-rollback:** Receivers (`open_relay_list_at`) reject
  payloads `> 950 B`, invalid URLs (non-`ws://`/`wss://`, whitespace/control
  chars), bad AEAD tags, invalid `admin_sig` against `admin_pubkey`, and
  timestamps more than `+300s` in the future (`MAX_RELAY_LIST_FUTURE_SKEW_SECS`).
  Only strictly newer `seq` values (`seq > current_seq`) replace the active
  `relay_urls` list. DHT publishing checks `i64::try_from(seq)` and rejects
  overflow with `InvalidData`. A mesh member holding `network_secret` can
  decrypt the list but cannot forge one without the admin's Ed25519 private key.
- **Scoped persistence:** `RelayListCache` (`relay_list.json`) binds persisted
  `(scope_id, seq, relay_urls)` to `BLAKE3(admin_pubkey || network_secret)` and
  saves atomically via a unique PID + counter temp filename opened with
  `create_new(true)` and Unix mode `0600`.
- **Publishing & failure semantics:** Both DHT and Nostr `publish_relay_list`
  propagate connect/send errors, timeouts, and NIP-01 `["OK", id, false, ...]`
  rejections; `MultiDiscovery` / `NostrDiscovery` fail unless at least one
  backend/relay accepts. `zw up` never auto-publishes an empty list, delays
  admin publishing until an initial lookup runs when no local `seq` is cached,
  updates `last_relay_list_publish` only on success, and retries failures after
  a 60s backoff. Offline admins publish via `zw relay publish --admin-key
  <path|-> [--relay-url <URL>...] [--retire] [--seq <u64>]`, which performs a
  best-effort pre-publish lookup when `--seq` is omitted.
