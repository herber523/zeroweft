use rand_core::OsRng;
use zeroweft_core::reassembler::{ChunkReassembler, DEFAULT_STALE_MS, MAX_PENDING_MESSAGES};
use zeroweft_core::{
    chunk_message, verify_mac2, CookieGuard, CookieReply, HandshakeChunk, COOKIE_REPLY_LEN,
    HS_INIT_LEN, MAX_CHUNK_PAYLOAD,
};

#[test]
fn cookie_reply_amplification_ratio_and_verification() {
    let ratio = (COOKIE_REPLY_LEN as f64) / (HS_INIT_LEN as f64);
    assert!(
        ratio < 1.0,
        "CookieReply ({COOKIE_REPLY_LEN} B) must be smaller than HS_INIT ({HS_INIT_LEN} B)"
    );
    assert_eq!(COOKIE_REPLY_LEN, 37);

    let mut guard = CookieGuard::new(&mut OsRng, 0);
    let ip_real = [203u8, 0, 113, 10];
    let ip_spoof = [198u8, 51, 100, 99];
    let mac1 = [0xAAu8; 16];

    let reply = guard.build_reply(&ip_real, 42, &mac1);
    let encoded = reply.encode();
    let decoded = CookieReply::decode(&encoded).unwrap();
    assert_eq!(decoded, reply);

    assert!(guard.verify_cookie(&ip_real, 42, &decoded.cookie));
    assert!(!guard.verify_cookie(&ip_spoof, 42, &decoded.cookie));
    assert!(!guard.verify_cookie(&ip_real, 99, &decoded.cookie));
    assert!(verify_mac2(&decoded.cookie, &mac1, &decoded.mac2));

    // Rotating the secret invalidates old cookies cleanly.
    guard.maybe_rotate(&mut OsRng, 120_001);
    assert!(!guard.verify_cookie(&ip_real, 42, &decoded.cookie));
}

#[test]
fn spoofed_handshake_flood_stays_bounded() {
    let mut reassembler = ChunkReassembler::new(DEFAULT_STALE_MS);
    let fake_init = vec![0x01u8; MAX_CHUNK_PAYLOAD + 100];

    for i in 1..=500u16 {
        let chunks = chunk_message(i, &fake_init);
        let c0 = HandshakeChunk::decode(&chunks[0]).unwrap();
        assert!(reassembler.insert(c0, i as u64).is_none());
        assert!(reassembler.pending_count() <= MAX_PENDING_MESSAGES);
    }
    assert_eq!(reassembler.pending_count(), MAX_PENDING_MESSAGES);
}
