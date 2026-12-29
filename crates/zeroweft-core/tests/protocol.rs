use rand_core::OsRng;
use zeroweft_core::reassembler::{ChunkReassembler, DEFAULT_STALE_MS, MAX_PENDING_MESSAGES};
use zeroweft_core::replay::ReplayWindow;
use zeroweft_core::wire::{
    chunk_message, HandshakeChunk, PacketType, CHUNK_HEADER_LEN, HS_INIT_LEN, HS_RESP_LEN,
    KEEPALIVE_LEN, MAX_CHUNK_PAYLOAD,
};
use zeroweft_core::{Identity, ReceiveEvent, SessionEngine};

fn new_pair() -> (SessionEngine, SessionEngine) {
    let init_id = Identity::generate(&mut OsRng);
    let resp_id = Identity::generate(&mut OsRng);
    let init_cfg = init_id.public_config();
    let resp_cfg = resp_id.public_config();
    (
        SessionEngine::new(init_id, resp_cfg),
        SessionEngine::new(resp_id, init_cfg),
    )
}

fn establish(initiator: &mut SessionEngine, responder: &mut SessionEngine, now_ms: u64) {
    let mut init_chunks = initiator.initiate_handshake(now_ms, &mut OsRng);
    assert_eq!(init_chunks.len(), 2);
    // Deliver chunks out of order (chunk 1 before chunk 0).
    init_chunks.reverse();

    let mut resp_chunks = Vec::new();
    for pkt in init_chunks {
        let out = responder.receive_packet(&pkt, now_ms, &mut OsRng);
        if !out.outbound.is_empty() {
            resp_chunks = out.outbound;
        }
    }
    assert_eq!(resp_chunks.len(), 2);
    // Deliver HS_RESP chunks out of order too.
    resp_chunks.reverse();

    for pkt in resp_chunks {
        let _ = initiator.receive_packet(&pkt, now_ms, &mut OsRng);
    }
    assert!(initiator.is_established());
    assert!(responder.is_established());
}

#[test]
fn wire_format_sizes_and_chunking() {
    let (mut init, _resp) = new_pair();
    let init_chunks = init.initiate_handshake(1_000, &mut OsRng);
    assert_eq!(HS_INIT_LEN, 1390);
    assert_eq!(HS_RESP_LEN, 1241);
    assert_eq!(KEEPALIVE_LEN, 13);
    assert_eq!(init_chunks.len(), 2);
    assert_eq!(init_chunks[0].len(), CHUNK_HEADER_LEN + MAX_CHUNK_PAYLOAD);
    assert_eq!(
        init_chunks[1].len(),
        CHUNK_HEADER_LEN + (HS_INIT_LEN - MAX_CHUNK_PAYLOAD)
    );
    assert_eq!(init_chunks[0][0], PacketType::HandshakeChunk as u8);
    assert_eq!(init_chunks[1][0], PacketType::HandshakeChunk as u8);

    // Unknown suite_id (e.g., reserved 0x02 for future ML-DSA) must be rejected.
    let mut raw = Vec::new();
    raw.extend_from_slice(&init_chunks[0][CHUNK_HEADER_LEN..]);
    raw.extend_from_slice(&init_chunks[1][CHUNK_HEADER_LEN..]);
    assert!(zeroweft_core::HsInit::decode(&raw).is_ok());
    raw[1] = 0x02;
    assert!(zeroweft_core::HsInit::decode(&raw).is_err());
}

#[test]
fn three_peers_generate_unique_nonzero_session_indices() {
    let mut indices = std::collections::HashSet::new();
    for _ in 0..3 {
        let (mut init, _resp) = new_pair();
        let _ = init.initiate_handshake(1_000, &mut OsRng);
        let idx = init.pending_session_index().expect("pending index");
        assert_ne!(idx, 0);
        assert!(indices.insert(idx), "session index collision: {idx}");
    }
    assert_eq!(indices.len(), 3);
}

#[test]
fn full_handshake_out_of_order_chunks() {
    let (mut init, mut resp) = new_pair();
    let mut init_chunks = init.initiate_handshake(100, &mut OsRng);
    init_chunks.reverse();

    let first = resp.receive_packet(&init_chunks[0], 100, &mut OsRng);
    assert_eq!(first.event, ReceiveEvent::None);
    assert!(first.outbound.is_empty());

    let second = resp.receive_packet(&init_chunks[1], 101, &mut OsRng);
    assert!(matches!(
        second.event,
        ReceiveEvent::HandshakeComplete {
            is_rekey: false,
            ..
        }
    ));
    assert_eq!(second.outbound.len(), 2);
    assert_eq!(
        second.outbound[0].len(),
        CHUNK_HEADER_LEN + MAX_CHUNK_PAYLOAD
    );
    assert_eq!(
        second.outbound[1].len(),
        CHUNK_HEADER_LEN + (HS_RESP_LEN - MAX_CHUNK_PAYLOAD)
    );

    let mut resp_chunks = second.outbound;
    resp_chunks.reverse();

    let r1 = init.receive_packet(&resp_chunks[0], 102, &mut OsRng);
    assert_eq!(r1.event, ReceiveEvent::None);

    let r2 = init.receive_packet(&resp_chunks[1], 103, &mut OsRng);
    assert!(matches!(
        r2.event,
        ReceiveEvent::HandshakeComplete {
            is_rekey: false,
            ..
        }
    ));
    assert!(init.is_established());
    assert!(resp.is_established());
}

#[test]
fn data_frame_roundtrip_and_keepalive() {
    let (mut init, mut resp) = new_pair();
    establish(&mut init, &mut resp, 500);

    let payload_i2r = b"IPv4-packet-initiator-to-responder";
    let frame_i2r = init.encrypt_data(payload_i2r).unwrap();
    assert_eq!(frame_i2r[0], PacketType::DataFrame as u8);
    let out = resp.receive_packet(&frame_i2r, 501, &mut OsRng);
    assert_eq!(out.event, ReceiveEvent::Data(payload_i2r.to_vec()));

    let payload_r2i = b"IPv6-packet-responder-to-initiator";
    let frame_r2i = resp.encrypt_data(payload_r2i).unwrap();
    let out = init.receive_packet(&frame_r2i, 502, &mut OsRng);
    assert_eq!(out.event, ReceiveEvent::Data(payload_r2i.to_vec()));

    // Tampered ciphertext is silently dropped.
    let mut tampered = init.encrypt_data(b"secret").unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let out = resp.receive_packet(&tampered, 503, &mut OsRng);
    assert_eq!(out.event, ReceiveEvent::None);

    // Authenticated Keepalive roundtrip (13-byte header + 16-byte AEAD tag).
    let ka = init.make_keepalive().unwrap();
    assert_eq!(ka.len(), KEEPALIVE_LEN + zeroweft_core::DATA_TAG_LEN);
    let out = resp.receive_packet(&ka, 504, &mut OsRng);
    assert_eq!(out.event, ReceiveEvent::Keepalive);

    // Replayed or forged Keepalive is silently dropped.
    assert_eq!(
        resp.receive_packet(&ka, 505, &mut OsRng).event,
        ReceiveEvent::None
    );
    let forged_ka = zeroweft_core::Keepalive {
        receiver_index: resp.active_session_index().unwrap(),
        counter: 999,
    }
    .encode();
    assert_eq!(
        resp.receive_packet(&forged_ka, 506, &mut OsRng).event,
        ReceiveEvent::None
    );
}

#[test]
fn identity_generate_derives_x25519_from_ed25519() {
    let generated = Identity::generate(&mut OsRng);
    let derived = Identity::from_ed25519_bytes(generated.ed25519_secret_bytes());
    assert_eq!(generated.node_id(), derived.node_id());
    assert_eq!(generated.x25519_public(), derived.x25519_public());
    assert_eq!(
        generated.x25519_secret_bytes(),
        derived.x25519_secret_bytes()
    );
}

#[test]
fn previous_session_expires_after_lifetime() {
    let (mut init, mut resp) = new_pair();
    establish(&mut init, &mut resp, 1_000);

    // Prepare an in-flight frame encrypted under the initial session.
    let old_frame = init.encrypt_data(b"in-flight-old").unwrap();

    // Perform an in-band rekey at t = 2_000 ms.
    let chunks = init.initiate_rekey(2_000, &mut OsRng);
    let mut resp_chunks = Vec::new();
    for c in chunks {
        resp_chunks.extend(resp.receive_packet(&c, 2_000, &mut OsRng).outbound);
    }
    for c in resp_chunks {
        init.receive_packet(&c, 2_000, &mut OsRng);
    }
    assert!(resp.previous_session_index().is_some());

    // Just before expiry, the old session frame is still accepted.
    let just_before = 2_000 + zeroweft_core::PREVIOUS_SESSION_LIFETIME_MS - 1;
    assert_eq!(
        resp.receive_packet(&old_frame, just_before, &mut OsRng)
            .event,
        ReceiveEvent::Data(b"in-flight-old".to_vec())
    );

    // Once PREVIOUS_SESSION_LIFETIME_MS has elapsed, the previous slot is evicted.
    let at_expiry = 2_000 + zeroweft_core::PREVIOUS_SESSION_LIFETIME_MS;
    resp.evict_stale_chunks(at_expiry);
    assert!(resp.previous_session_index().is_none());
}

#[test]
fn replay_window_and_data_replay_rejection() {
    // Direct unit check on the 64-bit sliding window.
    let mut w = ReplayWindow::new();
    assert!(w.accept(10));
    assert!(!w.accept(10)); // duplicate
    assert!(w.accept(5)); // out-of-order within window
    assert!(!w.accept(5)); // duplicate out-of-order
    assert!(w.accept(73)); // advances window (73 - 63 = 10 still in window)
    assert!(w.accept(11)); // diff = 62 -> accepted
    assert!(!w.accept(9)); // diff = 64 -> too old

    // End-to-end replay & out-of-order acceptance in SessionEngine.
    let (mut init, mut resp) = new_pair();
    establish(&mut init, &mut resp, 100);

    let f0 = init.encrypt_data(b"pkt0").unwrap();
    let f1 = init.encrypt_data(b"pkt1").unwrap();
    let f2 = init.encrypt_data(b"pkt2").unwrap();

    // Deliver f2, f0, f1 (out of order within window).
    assert_eq!(
        resp.receive_packet(&f2, 101, &mut OsRng).event,
        ReceiveEvent::Data(b"pkt2".to_vec())
    );
    assert_eq!(
        resp.receive_packet(&f0, 102, &mut OsRng).event,
        ReceiveEvent::Data(b"pkt0".to_vec())
    );
    assert_eq!(
        resp.receive_packet(&f1, 103, &mut OsRng).event,
        ReceiveEvent::Data(b"pkt1".to_vec())
    );

    // Replaying any of them is silently rejected.
    assert_eq!(
        resp.receive_packet(&f2, 104, &mut OsRng).event,
        ReceiveEvent::None
    );
    assert_eq!(
        resp.receive_packet(&f0, 105, &mut OsRng).event,
        ReceiveEvent::None
    );
    assert_eq!(
        resp.receive_packet(&f1, 106, &mut OsRng).event,
        ReceiveEvent::None
    );
}

#[test]
fn invalid_mac1_silently_dropped() {
    let (mut init, mut resp) = new_pair();

    // Corrupt last byte of MAC1 in Wire v2 HS_INIT (preceding 16-byte MAC2).
    let mut init_chunks = init.initiate_handshake(100, &mut OsRng);
    let mac1_idx = init_chunks[1].len() - 17;
    init_chunks[1][mac1_idx] ^= 0xFF;

    for pkt in init_chunks {
        let out = resp.receive_packet(&pkt, 100, &mut OsRng);
        assert_eq!(out.event, ReceiveEvent::None);
        assert!(out.outbound.is_empty());
    }
    assert!(!resp.is_established());

    // Valid HS_INIT -> corrupt MAC1 on HS_RESP.
    let (mut init2, mut resp2) = new_pair();
    let init_chunks2 = init2.initiate_handshake(200, &mut OsRng);
    let mut resp_chunks = Vec::new();
    for pkt in init_chunks2 {
        let out = resp2.receive_packet(&pkt, 200, &mut OsRng);
        if !out.outbound.is_empty() {
            resp_chunks = out.outbound;
        }
    }
    let last_r = resp_chunks[1].len() - 1;
    resp_chunks[1][last_r] ^= 0xAA;
    for pkt in resp_chunks {
        let out = init2.receive_packet(&pkt, 201, &mut OsRng);
        assert_eq!(out.event, ReceiveEvent::None);
        assert!(out.outbound.is_empty());
    }
    assert!(!init2.is_established());
}

#[test]
fn in_band_rekey_preserves_in_flight_packets() {
    let (mut init, mut resp) = new_pair();
    establish(&mut init, &mut resp, 1000);

    let old_idx_init = init.active_session_index().unwrap();
    let old_idx_resp = resp.active_session_index().unwrap();

    // Encrypt a packet under the old session before rekey completes (simulates in-flight packet).
    let in_flight_old = init.encrypt_data(b"in-flight-before-rekey").unwrap();

    // Perform in-band rekey initiated by initiator.
    let rekey_init = init.initiate_rekey(2000, &mut OsRng);
    let mut rekey_resp = Vec::new();
    for pkt in rekey_init {
        let out = resp.receive_packet(&pkt, 2001, &mut OsRng);
        if !out.outbound.is_empty() {
            assert!(matches!(
                out.event,
                ReceiveEvent::HandshakeComplete { is_rekey: true, .. }
            ));
            rekey_resp = out.outbound;
        }
    }
    assert_eq!(resp.previous_session_index(), Some(old_idx_resp));

    // In-flight packet from the old session still decrypts cleanly after responder rekeyed!
    let out = resp.receive_packet(&in_flight_old, 2002, &mut OsRng);
    assert_eq!(
        out.event,
        ReceiveEvent::Data(b"in-flight-before-rekey".to_vec())
    );

    // Complete rekey on initiator.
    for pkt in rekey_resp {
        let out = init.receive_packet(&pkt, 2003, &mut OsRng);
        if matches!(out.event, ReceiveEvent::HandshakeComplete { .. }) {
            assert!(matches!(
                out.event,
                ReceiveEvent::HandshakeComplete { is_rekey: true, .. }
            ));
        }
    }
    assert_eq!(init.previous_session_index(), Some(old_idx_init));
    assert_ne!(init.active_session_index().unwrap(), old_idx_init);
    assert_ne!(resp.active_session_index().unwrap(), old_idx_resp);

    // New traffic flows seamlessly over the rotated keys.
    let after_i2r = init.encrypt_data(b"after-rekey-i2r").unwrap();
    assert_eq!(
        resp.receive_packet(&after_i2r, 2004, &mut OsRng).event,
        ReceiveEvent::Data(b"after-rekey-i2r".to_vec())
    );
    let after_r2i = resp.encrypt_data(b"after-rekey-r2i").unwrap();
    assert_eq!(
        init.receive_packet(&after_r2i, 2005, &mut OsRng).event,
        ReceiveEvent::Data(b"after-rekey-r2i".to_vec())
    );
}

#[test]
fn chunk_reassembler_bounds_and_stale_eviction() {
    let mut r = ChunkReassembler::new(DEFAULT_STALE_MS);

    // Flood more than MAX_PENDING_MESSAGES incomplete messages.
    let payload = vec![0x42u8; MAX_CHUNK_PAYLOAD + 10];
    for id in 1..=(MAX_PENDING_MESSAGES as u16 + 5) {
        let chunks = chunk_message(id, &payload);
        let c0 = HandshakeChunk::decode(&chunks[0]).unwrap();
        assert!(r.insert(c0, id as u64).is_none());
    }
    assert_eq!(r.pending_count(), MAX_PENDING_MESSAGES);

    // Advance past stale threshold and evict everything.
    r.evict_stale(DEFAULT_STALE_MS + 100);
    assert_eq!(r.pending_count(), 0);
}

#[test]
fn simultaneous_handshake_glare_converges_deterministically() {
    let id_1 = Identity::generate(&mut OsRng);
    let id_2 = Identity::generate(&mut OsRng);
    let (low_id, high_id) = if id_1.node_id() < id_2.node_id() {
        (id_1, id_2)
    } else {
        (id_2, id_1)
    };
    let low_cfg = low_id.public_config();
    let high_cfg = high_id.public_config();

    // Case 1: Both HS_INIT cross in flight -> both converge to High's initiated session.
    let mut low = SessionEngine::new(low_id.clone(), high_cfg);
    let mut high = SessionEngine::new(high_id.clone(), low_cfg);

    let low_init = low.initiate_handshake(1_000, &mut OsRng);
    let high_init = high.initiate_handshake(1_000, &mut OsRng);
    assert!(low.has_pending_handshake());
    assert!(high.has_pending_handshake());

    // High NodeId answers the inbound HS_INIT (never drops it) AND keeps pending intact.
    let mut high_resp = Vec::new();
    let mut high_answered = false;
    for pkt in low_init {
        let out = high.receive_packet(&pkt, 1_001, &mut OsRng);
        if matches!(
            out.event,
            ReceiveEvent::HandshakeComplete {
                is_rekey: false,
                ..
            }
        ) {
            high_answered = true;
        }
        high_resp.extend(out.outbound);
    }
    assert!(high_answered);
    assert!(high.is_established());
    assert!(high.has_pending_handshake());
    assert_eq!(high_resp.len(), 2);

    // Low NodeId yields: clears its pending handshake, accepts High's HS_INIT, replies with HS_RESP.
    let mut low_resp = Vec::new();
    let mut low_established = false;
    for pkt in high_init {
        let out = low.receive_packet(&pkt, 1_002, &mut OsRng);
        if matches!(
            out.event,
            ReceiveEvent::HandshakeComplete {
                is_rekey: false,
                ..
            }
        ) {
            low_established = true;
        }
        low_resp.extend(out.outbound);
    }
    assert!(low_established);
    assert!(low.is_established());
    assert!(!low.has_pending_handshake());
    assert_eq!(low_resp.len(), 2);

    // Late HS_RESP arriving at Low must NOT overwrite Low's responder session.
    for pkt in high_resp {
        let out = low.receive_packet(&pkt, 1_003, &mut OsRng);
        assert_eq!(out.event, ReceiveEvent::None);
    }

    // High NodeId receives Low's HS_RESP and promotes smoothly (responder session shifts to previous).
    let mut high_promoted = false;
    for pkt in low_resp {
        let out = high.receive_packet(&pkt, 1_004, &mut OsRng);
        if matches!(out.event, ReceiveEvent::HandshakeComplete { .. }) {
            high_promoted = true;
        }
    }
    assert!(high_promoted);
    assert!(high.previous_session_index().is_some());

    // Bidirectional encrypted traffic works seamlessly on the converged session.
    let f_l2h = low.encrypt_data(b"low-to-high").unwrap();
    assert_eq!(
        high.receive_packet(&f_l2h, 1_005, &mut OsRng).event,
        ReceiveEvent::Data(b"low-to-high".to_vec())
    );
    let f_h2l = high.encrypt_data(b"high-to-low").unwrap();
    assert_eq!(
        low.receive_packet(&f_h2l, 1_006, &mut OsRng).event,
        ReceiveEvent::Data(b"high-to-low".to_vec())
    );

    // Case 2: High's outbound HS_INIT is dropped by Low's closed Cone NAT ->
    // High STILL answers Low's HS_INIT so the session establishes with zero deadlock.
    let mut low2 = SessionEngine::new(low_id, high_cfg);
    let mut high2 = SessionEngine::new(high_id, low_cfg);
    let low2_init = low2.initiate_handshake(2_000, &mut OsRng);
    let _dropped_high2_init = high2.initiate_handshake(2_000, &mut OsRng);

    let mut high2_resp = Vec::new();
    for pkt in low2_init {
        high2_resp.extend(high2.receive_packet(&pkt, 2_001, &mut OsRng).outbound);
    }
    assert!(high2.is_established());
    assert_eq!(high2_resp.len(), 2);

    for pkt in high2_resp {
        low2.receive_packet(&pkt, 2_002, &mut OsRng);
    }
    assert!(low2.is_established());
    let f1 = low2.encrypt_data(b"nat-l2h").unwrap();
    assert_eq!(
        high2.receive_packet(&f1, 2_003, &mut OsRng).event,
        ReceiveEvent::Data(b"nat-l2h".to_vec())
    );
    let f2 = high2.encrypt_data(b"nat-h2l").unwrap();
    assert_eq!(
        low2.receive_packet(&f2, 2_004, &mut OsRng).event,
        ReceiveEvent::Data(b"nat-h2l".to_vec())
    );
}
