//! Zero-dependency release benchmark harness for `zeroweft-core`.
//!
//! Run with:
//!   cargo run --release -p zeroweft-core --example bench

use std::hint::black_box;
use std::time::{Duration, Instant};

use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use rand_core::OsRng;
use zeroweft_core::{Identity, PeerConfig, RosterBuilder, RosterEntry, RosterPage, SessionEngine};

fn mean_and_p95_us(samples: &mut [Duration]) -> (f64, f64) {
    samples.sort_unstable();
    let total: f64 = samples.iter().map(|d| d.as_secs_f64() * 1e6).sum();
    let mean = total / (samples.len() as f64);
    let p95_idx = ((samples.len() * 95) / 100).min(samples.len().saturating_sub(1));
    let p95 = samples[p95_idx].as_secs_f64() * 1e6;
    (mean, p95)
}

fn establish_pair() -> (SessionEngine, SessionEngine, Identity, Identity) {
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let mut a = SessionEngine::new(
        id_a.clone(),
        PeerConfig {
            node_id: id_b.node_id(),
            x25519_public: id_b.x25519_public(),
        },
    );
    let mut b = SessionEngine::new(
        id_b.clone(),
        PeerConfig {
            node_id: id_a.node_id(),
            x25519_public: id_a.x25519_public(),
        },
    );
    let init = a.initiate_handshake(1_000_000_000, &mut OsRng);
    let mut resp = Vec::new();
    for pkt in init {
        let out = b.receive_packet(&pkt, 1, &mut OsRng);
        resp.extend(out.outbound);
    }
    for pkt in resp {
        a.receive_packet(&pkt, 2, &mut OsRng);
    }
    assert!(a.is_established() && b.is_established());
    (a, b, id_a, id_b)
}

fn bench_handshake() {
    let id_a = Identity::generate(&mut OsRng);
    let id_b = Identity::generate(&mut OsRng);
    let cfg_a = PeerConfig {
        node_id: id_b.node_id(),
        x25519_public: id_b.x25519_public(),
    };
    let cfg_b = PeerConfig {
        node_id: id_a.node_id(),
        x25519_public: id_a.x25519_public(),
    };

    let run_one = |ts: u64| {
        let mut a = SessionEngine::new(id_a.clone(), cfg_a);
        let mut b = SessionEngine::new(id_b.clone(), cfg_b);
        let init = a.initiate_handshake(ts, &mut OsRng);
        let mut resp = Vec::new();
        for pkt in init {
            resp.extend(b.receive_packet(&pkt, 1, &mut OsRng).outbound);
        }
        for pkt in resp {
            black_box(a.receive_packet(&pkt, 2, &mut OsRng));
        }
        assert!(a.is_established() && b.is_established());
    };

    for i in 0..20u64 {
        run_one(1_000_000_000 + i * 1_000_000);
    }

    let iters = 300usize;
    let mut samples = Vec::with_capacity(iters);
    for i in 0..iters {
        let ts = 2_000_000_000 + (i as u64) * 1_000_000;
        let t0 = Instant::now();
        run_one(ts);
        samples.push(t0.elapsed());
    }
    let (mean_us, p95_us) = mean_and_p95_us(&mut samples);
    let hs_per_sec = 1_000_000.0 / mean_us;
    println!(
        "handshake_full_pq   iters={iters:>6}  mean={mean_us:>8.1} us  p95={p95_us:>8.1} us  rate={hs_per_sec:>8.0} hs/s"
    );
}

fn bench_data_plane() {
    let (mut a, mut b, _, _) = establish_pair();
    let payload = [0x42u8; 1280];

    for _ in 0..500 {
        let frame = a.encrypt_data(&payload).unwrap();
        black_box(b.receive_packet(&frame, 10, &mut OsRng));
    }

    let iters = 50_000usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let frame = a.encrypt_data(black_box(&payload)).unwrap();
        black_box(b.receive_packet(&frame, 10, &mut OsRng));
    }
    let elapsed = t0.elapsed();
    let secs = elapsed.as_secs_f64();
    let kpps = (iters as f64) / secs / 1_000.0;
    let mbps = (iters as f64) * (payload.len() as f64) * 8.0 / secs / 1_000_000.0;
    println!(
        "aead_1280B_enc_dec  iters={iters:>6}  elapsed={secs:>6.3} s   rate={kpps:>8.1} kpps  throughput={mbps:>7.1} Mbps"
    );
}

fn bench_peer_relay_mac() {
    let (a, b, _, id_b) = establish_pair();
    let inner = [0x77u8; 1280];
    let peer_id = id_b.node_id();

    for _ in 0..1_000 {
        let tag = a.compute_peer_relay_tag(&peer_id, &inner).unwrap();
        assert!(b.verify_peer_relay_tag(&peer_id, &inner, &tag));
    }

    let iters = 200_000usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        let tag = a
            .compute_peer_relay_tag(&peer_id, black_box(&inner))
            .unwrap();
        let ok = b.verify_peer_relay_tag(&peer_id, black_box(&inner), &tag);
        black_box(ok);
    }
    let elapsed = t0.elapsed();
    let secs = elapsed.as_secs_f64();
    let ns_per_op = elapsed.as_nanos() as f64 / (iters as f64);
    let mpps = (iters as f64) / secs / 1_000_000.0;
    println!(
        "peer_relay_mac_1280 iters={iters:>6}  elapsed={secs:>6.3} s   cost={ns_per_op:>8.1} ns/op  rate={mpps:>5.2} Mpps"
    );
}

fn bench_announce_aead_and_roster() {
    // 227 B worst-case PeerAnnouncement (8 IPv6 addresses + can_relay flags byte) envelope.
    let secret = [0x55u8; 32];
    let key = blake3::derive_key("zeroweft-announce-aead-v1", &secret);
    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = Nonce::from_slice(&[0x11u8; 12]);
    let magic = [0x5Au8, 0x57u8];
    let plain = [0x33u8; 227];

    let iters_ann = 100_000usize;
    let t0 = Instant::now();
    for _ in 0..iters_ann {
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: black_box(&plain),
                    aad: &magic,
                },
            )
            .unwrap();
        let dec = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: black_box(&ct),
                    aad: &magic,
                },
            )
            .unwrap();
        black_box(dec);
    }
    let el_ann = t0.elapsed();
    println!(
        "announce_aead_227B  iters={iters_ann:>6}  elapsed={:>6.3} s   cost={:>8.1} ns/op",
        el_ann.as_secs_f64(),
        el_ann.as_nanos() as f64 / (iters_ann as f64)
    );

    // SignedRoster v2 (type=3) page decode + Ed25519 verify.
    let admin = Identity::generate(&mut OsRng);
    let entries: Vec<RosterEntry> = (0..5)
        .map(|i| RosterEntry {
            node_id: Identity::generate(&mut OsRng).node_id(),
            name: format!("node-{i}"),
            advertised_routes: vec!["192.168.10.0/24".to_string()],
            acl_rules: vec!["tcp:22".to_string(), "icmp".to_string()],
        })
        .collect();
    let (_, pages) = RosterBuilder::build_pages(1, 1_700_000_000, &entries, &admin).unwrap();
    let raw = pages[0].encode();
    let pubkey = admin.node_id();

    let iters_roster = 5_000usize;
    let t1 = Instant::now();
    for _ in 0..iters_roster {
        let page = RosterPage::decode(black_box(&raw)).unwrap();
        assert!(black_box(page.verify(&pubkey)));
    }
    let el_r = t1.elapsed();
    println!(
        "roster_v2_verify    iters={iters_roster:>6}  elapsed={:>6.3} s   cost={:>8.1} us/op  page_bytes={}",
        el_r.as_secs_f64(),
        el_r.as_secs_f64() * 1e6 / (iters_roster as f64),
        raw.len()
    );
}

fn main() {
    println!("zeroweft-core release benchmark");
    println!("-------------------------------");
    bench_handshake();
    bench_data_plane();
    bench_peer_relay_mac();
    bench_announce_aead_and_roster();
}
