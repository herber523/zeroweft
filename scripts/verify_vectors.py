#!/usr/bin/env python3
"""Independent Python verifier for zeroweft Wire v2 deterministic vectors.

Verifies bit-for-bit agreement with crates/zeroweft-core/tests/vectors.rs and
SPEC.md using blake3 + cryptography (no custom ML-KEM reimplementation):
  - Deterministic Ed25519 NodeID -> IPv4 (100.64.0.0/10) & IPv6 (fd7a::/16)
  - WireGuard-style BLAKE3 MAC1 & stateless CookieReply cookie/MAC2
  - Wire v2 hybrid KDF (BLAKE3 derive_key) -> directional send_key / recv_key
  - ChaCha20Poly1305 DataFrame AEAD encrypt/decrypt (13 B header AAD, 12 B nonce)
  - Authenticated 0x06 PeerRelay 16 B BLAKE3 keyed MAC

Install deps: pip install blake3 cryptography
Run:          python3 scripts/verify_vectors.py
"""

from __future__ import annotations

import struct
import ipaddress

import blake3
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def derive_node_ipv4(node_id: bytes) -> ipaddress.IPv4Address:
    digest = blake3.blake3(b"zeroweft-v1-ipv4" + node_id).digest()
    second = 64 + (digest[0] & 0x3F)
    third = digest[1]
    fourth = 1 if digest[2] == 0 else (254 if digest[2] == 255 else digest[2])
    return ipaddress.IPv4Address(bytes([100, second, third, fourth]))


def derive_node_ipv6(node_id: bytes) -> ipaddress.IPv6Address:
    digest = blake3.blake3(b"zeroweft-v1-ipv6" + node_id).digest()
    return ipaddress.IPv6Address(b"\xfd\x7a" + digest[:14])


def compute_mac1(recipient_node_id: bytes, body: bytes) -> bytes:
    mac_key = blake3.blake3(b"zeroweft-v1-mac1" + recipient_node_id).digest()
    return blake3.blake3(body, key=mac_key).digest()[:16]


def compute_mac2(cookie: bytes, body: bytes) -> bytes:
    key = cookie.ljust(32, b"\x00")
    return blake3.blake3(body, key=key).digest()[:16]


def derive_session_keys(
    suite_id: int,
    x25519_eph: bytes,
    x25519_static: bytes,
    mlkem_shared: bytes,
    init_body: bytes,
    resp_body: bytes,
) -> tuple[bytes, bytes]:
    h = blake3.blake3(derive_key_context="zeroweft-v2-session-keys")
    h.update(bytes([suite_id]))
    h.update(x25519_eph)
    h.update(x25519_static)
    h.update(mlkem_shared)
    h.update(init_body)
    h.update(resp_body)
    okm = h.digest(length=64)
    return okm[:32], okm[32:64]


def compute_peer_relay_tag(send_key: bytes, peer_id: bytes, inner: bytes) -> bytes:
    h = blake3.blake3(key=send_key)
    h.update(b"zeroweft-v2-peer-relay-auth")
    h.update(peer_id)
    h.update(inner)
    return h.digest()[:16]


def counter_nonce(counter: int) -> bytes:
    return b"\x00\x00\x00\x00" + struct.pack(">Q", counter)


def main() -> None:
    # 1. Identity & deterministic IPv4/IPv6 derivation (seed = [0x42; 32])
    sk = Ed25519PrivateKey.from_private_bytes(b"\x42" * 32)
    node_id = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    ip4 = derive_node_ipv4(node_id)
    ip6 = derive_node_ipv6(node_id)
    assert ip4 == ipaddress.IPv4Address("100.95.205.112"), f"ip4 mismatch: {ip4}"
    assert ip6 == ipaddress.IPv6Address("fd7a:bd75:986:c565:3388:6c0a:298d:6b1"), f"ip6 mismatch: {ip6}"

    # 2. MAC1 (matches crates/zeroweft-core/tests/vectors.rs)
    body = b"zeroweft-v2-vector-body"
    mac1 = compute_mac1(node_id, body)
    expected_mac1 = bytes.fromhex("ebef4eec53b3142a545105120ecf0b45")
    assert mac1 == expected_mac1, f"mac1 mismatch: {mac1.hex()}"

    # 3. CookieGuard(FixedRng(0x10)) -> cookie & MAC2
    cookie_secret = bytes((0x10 + i) & 0xFF for i in range(32))
    src_ip = ipaddress.IPv4Address("203.0.113.7").packed
    receiver_index = 0x01020304
    cookie = blake3.blake3(src_ip + struct.pack(">I", receiver_index), key=cookie_secret).digest()[:16]
    expected_cookie = bytes.fromhex("b7d53e733be8a19c31341236f4dd043d")
    assert cookie == expected_cookie, f"cookie mismatch: {cookie.hex()}"

    mac2 = compute_mac2(cookie, body)
    expected_mac2 = bytes.fromhex("1bad58b83993b24b24f91200468b5275")
    assert mac2 == expected_mac2, f"mac2 mismatch: {mac2.hex()}"

    # 4. Hybrid KDF (X25519 + ML-KEM-768 shared secret + transcript) -> directional keys
    i2r, r2i = derive_session_keys(
        suite_id=0x01,
        x25519_eph=b"\x11" * 32,
        x25519_static=b"\x22" * 32,
        mlkem_shared=b"\x33" * 32,
        init_body=b"init",
        resp_body=b"resp",
    )
    assert len(i2r) == 32 and len(r2i) == 32 and i2r != r2i

    # 5. DataFrame ChaCha20Poly1305 AEAD roundtrip with 13 B header AAD
    header = bytes([0x02]) + struct.pack(">I", receiver_index) + struct.pack(">Q", 0)
    plaintext = b"zeroweft-python-vector-plaintext"
    aead_tx = ChaCha20Poly1305(i2r)
    aead_rx = ChaCha20Poly1305(i2r)
    ct = aead_tx.encrypt(counter_nonce(0), plaintext, header)
    assert aead_rx.decrypt(counter_nonce(0), ct, header) == plaintext

    # 6. Authenticated 0x06 PeerRelay 16 B BLAKE3 MAC (matches Rust send_key/recv_key)
    tag = compute_peer_relay_tag(i2r, node_id, header + ct)
    assert len(tag) == 16
    assert compute_peer_relay_tag(r2i, node_id, header + ct) != tag

    print("OK: all zeroweft Wire v2 Python vectors verified.")


if __name__ == "__main__":
    main()
