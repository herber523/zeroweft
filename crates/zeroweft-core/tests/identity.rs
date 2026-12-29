use rand_core::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroweft_core::{
    derive_node_ipv4, derive_node_ipv6, derive_x25519_public_from_ed25519,
    derive_x25519_secret_from_ed25519, Identity, PeerConfig, ReceiveEvent, SessionEngine,
};

#[test]
fn ed25519_to_x25519_dh_agreement() {
    let raw_a = Identity::generate(&mut OsRng).ed25519_secret_bytes();
    let raw_b = Identity::generate(&mut OsRng).ed25519_secret_bytes();

    let id_a = Identity::from_ed25519_bytes(raw_a);
    let id_b = Identity::from_ed25519_bytes(raw_b);

    let x_sec_a = StaticSecret::from(derive_x25519_secret_from_ed25519(&raw_a));
    let x_sec_b = StaticSecret::from(derive_x25519_secret_from_ed25519(&raw_b));

    let x_pub_a = derive_x25519_public_from_ed25519(&id_a.node_id()).unwrap();
    let x_pub_b = derive_x25519_public_from_ed25519(&id_b.node_id()).unwrap();

    // Derived public key from Ed25519 pubkey must match scalar-derived public key.
    assert_eq!(x_pub_a, id_a.x25519_public());
    assert_eq!(x_pub_b, id_b.x25519_public());

    // DH shared secrets must agree identically on both sides.
    let ss_ab = x_sec_a.diffie_hellman(&PublicKey::from(x_pub_b));
    let ss_ba = x_sec_b.diffie_hellman(&PublicKey::from(x_pub_a));
    assert_eq!(ss_ab.to_bytes(), ss_ba.to_bytes());

    // Full PQ SessionEngine handshake succeeds using ONLY Ed25519-derived X25519 keys.
    let peer_b = PeerConfig {
        node_id: id_b.node_id(),
        x25519_public: x_pub_b,
    };
    let peer_a = PeerConfig {
        node_id: id_a.node_id(),
        x25519_public: x_pub_a,
    };
    let mut eng_a = SessionEngine::new(id_a, peer_b);
    let mut eng_b = SessionEngine::new(id_b, peer_a);

    let init_chunks = eng_a.initiate_handshake(1, &mut OsRng);
    let mut resp_chunks = Vec::new();
    for pkt in init_chunks {
        let out = eng_b.receive_packet(&pkt, 1, &mut OsRng);
        if !out.outbound.is_empty() {
            resp_chunks = out.outbound;
        }
    }
    for pkt in resp_chunks {
        let _ = eng_a.receive_packet(&pkt, 2, &mut OsRng);
    }

    let ct = eng_a.encrypt_data(b"single-key-handshake-ok").unwrap();
    let got = eng_b.receive_packet(&ct, 3, &mut OsRng);
    assert_eq!(
        got.event,
        ReceiveEvent::Data(b"single-key-handshake-ok".to_vec())
    );
}

#[test]
fn deterministic_ipv4_and_ipv6_derivation() {
    let id_a = Identity::generate(&mut OsRng).node_id();
    let id_b = Identity::generate(&mut OsRng).node_id();

    let v4_a1 = derive_node_ipv4(&id_a);
    let v4_a2 = derive_node_ipv4(&id_a);
    let v4_b = derive_node_ipv4(&id_b);

    assert_eq!(v4_a1, v4_a2);
    assert_ne!(v4_a1, v4_b);
    let o = v4_a1.octets();
    assert_eq!(o[0], 100);
    assert!(
        (64..=127).contains(&o[1]),
        "second octet out of /10: {}",
        o[1]
    );
    assert!((1..=254).contains(&o[3]), "fourth octet on edge: {}", o[3]);

    let v6_a1 = derive_node_ipv6(&id_a);
    let v6_a2 = derive_node_ipv6(&id_a);
    let v6_b = derive_node_ipv6(&id_b);

    assert_eq!(v6_a1, v6_a2);
    assert_ne!(v6_a1, v6_b);
    assert_eq!(v6_a1.octets()[0], 0xfd);
    assert_eq!(v6_a1.octets()[1], 0x7a);
}
