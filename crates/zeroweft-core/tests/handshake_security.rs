use rand_core::OsRng;
use zeroweft_core::{Identity, ReceiveEvent, SessionEngine};

fn new_pair() -> (SessionEngine, SessionEngine, Identity, Identity) {
    let init_id = Identity::generate(&mut OsRng);
    let resp_id = Identity::generate(&mut OsRng);
    let init = SessionEngine::new(init_id.clone(), resp_id.public_config());
    let resp = SessionEngine::new(resp_id.clone(), init_id.public_config());
    (init, resp, init_id, resp_id)
}

#[test]
fn replayed_hs_init_same_or_older_timestamp_rejected() {
    let (mut init, mut resp, init_id, resp_id) = new_pair();

    let init_100 = init.initiate_handshake(100, &mut OsRng);
    let mut got_resp = false;
    for pkt in &init_100 {
        let out = resp.receive_packet(pkt, 100, &mut OsRng);
        if matches!(out.event, ReceiveEvent::HandshakeComplete { .. }) {
            got_resp = true;
        }
    }
    assert!(got_resp);

    // Replaying exact same HS_INIT (ts=100) must be silently rejected.
    for pkt in &init_100 {
        let out = resp.receive_packet(pkt, 101, &mut OsRng);
        assert_eq!(out.event, ReceiveEvent::None);
        assert!(out.outbound.is_empty());
    }

    // Older HS_INIT (ts=99) from an earlier instance with the same identity must also be rejected.
    let mut older_init = SessionEngine::new(init_id, resp_id.public_config());
    let init_99 = older_init.initiate_handshake(99, &mut OsRng);
    for pkt in &init_99 {
        let out = resp.receive_packet(pkt, 102, &mut OsRng);
        assert_eq!(out.event, ReceiveEvent::None);
        assert!(out.outbound.is_empty());
    }

    // Strictly newer HS_INIT (ts=101) succeeds.
    let init_101 = init.initiate_handshake(101, &mut OsRng);
    let mut rekey_ok = false;
    for pkt in &init_101 {
        let out = resp.receive_packet(pkt, 103, &mut OsRng);
        if matches!(
            out.event,
            ReceiveEvent::HandshakeComplete { is_rekey: true, .. }
        ) {
            rekey_ok = true;
        }
    }
    assert!(rekey_ok);
}

#[test]
fn tampered_hs_init_and_hs_resp_rejected() {
    // Offsets inside HS_INIT chunk payloads:
    // - ML-KEM ek starts at byte 101 (inside chunk 0 payload offset 5+101 = 106)
    // - timestamp_ms starts at byte 1285 (chunk 1 payload offset 5+285 = 290)
    // - signature starts at byte 1293 (chunk 1 payload offset 5+293 = 298)
    for (chunk_idx, byte_idx) in [(0usize, 106usize), (1, 290), (1, 298)] {
        let (mut init, mut resp, _, _) = new_pair();
        let mut chunks = init.initiate_handshake(500, &mut OsRng);
        chunks[chunk_idx][byte_idx] ^= 0x01;
        for pkt in chunks {
            let out = resp.receive_packet(&pkt, 500, &mut OsRng);
            assert_eq!(out.event, ReceiveEvent::None);
            assert!(out.outbound.is_empty());
        }
        assert!(!resp.is_established());
    }

    // Offsets inside HS_RESP chunk payloads:
    // - ML-KEM ct starts at byte 73 (chunk 0 payload offset 5+73 = 78)
    // - signature starts at byte 1161 (chunk 1 payload offset 5+161 = 166)
    for (chunk_idx, byte_idx) in [(0usize, 78usize), (1, 166)] {
        let (mut init, mut resp, _, _) = new_pair();
        let init_chunks = init.initiate_handshake(600, &mut OsRng);
        let mut resp_chunks = Vec::new();
        for pkt in init_chunks {
            let out = resp.receive_packet(&pkt, 600, &mut OsRng);
            if !out.outbound.is_empty() {
                resp_chunks = out.outbound;
            }
        }
        resp_chunks[chunk_idx][byte_idx] ^= 0x80;
        for pkt in resp_chunks {
            let out = init.receive_packet(&pkt, 601, &mut OsRng);
            assert_eq!(out.event, ReceiveEvent::None);
        }
        assert!(!init.is_established());
    }
}

#[test]
fn identity_substitution_rejected() {
    let init_a = Identity::generate(&mut OsRng);
    let resp_b = Identity::generate(&mut OsRng);
    let impostor_c = Identity::generate(&mut OsRng);

    // Responder B only trusts peer A.
    let mut resp = SessionEngine::new(resp_b.clone(), init_a.public_config());
    // Impostor C tries to initiate a handshake toward B.
    let mut c_eng = SessionEngine::new(impostor_c, resp_b.public_config());
    let c_chunks = c_eng.initiate_handshake(1_000, &mut OsRng);

    for pkt in c_chunks {
        let out = resp.receive_packet(&pkt, 1_000, &mut OsRng);
        assert_eq!(out.event, ReceiveEvent::None);
        assert!(out.outbound.is_empty());
    }
    assert!(!resp.is_established());
}
