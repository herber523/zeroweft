use rand_core::OsRng;
use zeroweft_core::{BlocklistError, BlocklistState, Identity, SignedBlocklist};

#[test]
fn signed_blocklist_roundtrip_and_signature() {
    let admin = Identity::generate(&mut OsRng);
    let other = Identity::generate(&mut OsRng);
    let revoked_1 = Identity::generate(&mut OsRng).node_id();
    let revoked_2 = Identity::generate(&mut OsRng).node_id();

    let list = SignedBlocklist::sign(&admin, 1, 1_700_000_000, vec![revoked_1, revoked_2]);
    assert!(list.verify(&admin.node_id()));
    assert!(!list.verify(&other.node_id()));
    assert!(list.is_revoked(&revoked_1));
    assert!(!list.is_revoked(&other.node_id()));

    let encoded = list.encode();
    let decoded = SignedBlocklist::decode(&encoded).unwrap();
    assert_eq!(decoded, list);
    assert!(decoded.verify(&admin.node_id()));

    // Tampering invalidates the signature.
    let mut tampered = decoded.clone();
    tampered.version = 2;
    assert!(!tampered.verify(&admin.node_id()));
}

#[test]
fn signed_blocklist_anti_rollback_enforcement() {
    let admin = Identity::generate(&mut OsRng);
    let wrong_admin = Identity::generate(&mut OsRng);
    let peer = Identity::generate(&mut OsRng).node_id();

    let mut state = BlocklistState::new(admin.node_id());
    assert_eq!(state.current_version(), None);
    assert!(!state.is_revoked(&peer));

    // Reject manifest signed by untrusted key.
    let forged = SignedBlocklist::sign(&wrong_admin, 5, 100, vec![peer]);
    assert_eq!(state.apply(&forged), Err(BlocklistError::InvalidSignature));
    assert!(!state.is_revoked(&peer));

    // Accept v2.
    let v2 = SignedBlocklist::sign(&admin, 2, 200, vec![peer]);
    assert_eq!(state.apply(&v2), Ok(vec![peer]));
    assert_eq!(state.current_version(), Some(2));
    assert!(state.is_revoked(&peer));

    // Reject equal version (v2) and older version (v1).
    assert_eq!(
        state.apply(&v2),
        Err(BlocklistError::StaleVersion {
            current: 2,
            incoming: 2
        })
    );
    let v1 = SignedBlocklist::sign(&admin, 1, 100, vec![]);
    assert_eq!(
        state.apply(&v1),
        Err(BlocklistError::StaleVersion {
            current: 2,
            incoming: 1
        })
    );
    assert!(state.is_revoked(&peer));

    // Accept strictly newer v3 clearing the revocation.
    let v3 = SignedBlocklist::sign(&admin, 3, 300, vec![]);
    assert_eq!(state.apply(&v3), Ok(vec![]));
    assert_eq!(state.current_version(), Some(3));
    assert!(!state.is_revoked(&peer));
}

#[test]
fn blocklist_gossip_rejects_oversized_payload() {
    use zeroweft_core::{CoreError, PeerConfig, SessionEngine, MAX_GOSSIP_PAYLOAD};

    let admin = Identity::generate(&mut OsRng);
    let a = Identity::generate(&mut OsRng);
    let b = Identity::generate(&mut OsRng);

    let mut eng_a = SessionEngine::new(
        a.clone(),
        PeerConfig {
            node_id: b.node_id(),
            x25519_public: b.x25519_public(),
        },
    );
    let mut eng_b = SessionEngine::new(
        b.clone(),
        PeerConfig {
            node_id: a.node_id(),
            x25519_public: a.x25519_public(),
        },
    );
    let init_chunks = eng_a.initiate_handshake(100, &mut OsRng);
    let mut resp_chunks = Vec::new();
    for c in init_chunks {
        resp_chunks.extend(eng_b.receive_packet(&c, 100, &mut OsRng).outbound);
    }
    for c in resp_chunks {
        eng_a.receive_packet(&c, 100, &mut OsRng);
    }

    // 40 revoked NodeIDs = 1280+ bytes > MAX_GOSSIP_PAYLOAD (1100 bytes).
    let many: Vec<_> = (0..40)
        .map(|_| Identity::generate(&mut OsRng).node_id())
        .collect();
    let big = SignedBlocklist::sign(&admin, 1, 1_700_000_000, many);
    assert!(big.encode().len() > MAX_GOSSIP_PAYLOAD);
    assert_eq!(
        eng_a.encrypt_blocklist_gossip(&big),
        Err(CoreError::InvalidWire(
            "blocklist gossip payload exceeds MAX_GOSSIP_PAYLOAD"
        ))
    );
}

#[test]
fn paginated_blocklist_gossip_reassembly_and_enforcement() {
    use zeroweft_core::{
        BlocklistGossipReassembler, PeerConfig, ReceiveEvent, SessionEngine, MAX_GOSSIP_PAYLOAD,
    };

    let admin = Identity::generate(&mut OsRng);
    let a = Identity::generate(&mut OsRng);
    let b = Identity::generate(&mut OsRng);

    let mut eng_a = SessionEngine::new(
        a.clone(),
        PeerConfig {
            node_id: b.node_id(),
            x25519_public: b.x25519_public(),
        },
    );
    let mut eng_b = SessionEngine::new(
        b.clone(),
        PeerConfig {
            node_id: a.node_id(),
            x25519_public: a.x25519_public(),
        },
    );
    let init_chunks = eng_a.initiate_handshake(100, &mut OsRng);
    let mut resp_chunks = Vec::new();
    for c in init_chunks {
        resp_chunks.extend(eng_b.receive_packet(&c, 100, &mut OsRng).outbound);
    }
    for c in resp_chunks {
        eng_a.receive_packet(&c, 100, &mut OsRng);
    }

    // 80 revoked NodeIDs = ~2644 bytes -> spans 3 gossip pages, each <= 1100 bytes.
    let many: Vec<_> = (0..80)
        .map(|_| Identity::generate(&mut OsRng).node_id())
        .collect();
    let big = SignedBlocklist::sign(&admin, 7, 1_700_000_700, many.clone());
    let plain_pages = big.encode_gossip_pages();
    assert!(plain_pages.len() >= 3);
    for p in &plain_pages {
        assert!(p.len() <= MAX_GOSSIP_PAYLOAD);
    }

    // Send encrypted pages out of order and reassemble on B.
    let mut frames = eng_a.encrypt_blocklist_gossip_pages(&big).unwrap();
    frames.reverse();

    let mut reasm = BlocklistGossipReassembler::new();
    let mut assembled = None;
    for frame in frames {
        let outcome = eng_b.receive_packet(&frame, 200, &mut OsRng);
        if let ReceiveEvent::BlocklistGossip(bytes) = outcome.event {
            if let Some(list) = reasm.insert(&bytes) {
                assembled = Some(list);
            }
        }
    }

    let list = assembled.expect("multi-page blocklist should reassemble");
    assert_eq!(list.version, 7);
    assert_eq!(list.revoked_nodes.len(), 80);

    let mut state = BlocklistState::new(admin.node_id());
    state.apply(&list).unwrap();
    assert!(state.is_revoked(&many[0]));
    assert!(state.is_revoked(&many[79]));
}

#[test]
fn gossip_reassembler_rejects_excessive_page_total() {
    use zeroweft_core::{
        BlocklistGossipReassembler, GOSSIP_PAGE_HEADER_LEN, GOSSIP_PAGE_MAGIC, MAX_GOSSIP_PAGES,
    };
    let mut r = BlocklistGossipReassembler::new();
    let mut frame = vec![0u8; GOSSIP_PAGE_HEADER_LEN + 8];
    frame[0] = GOSSIP_PAGE_MAGIC;
    frame[1..9].copy_from_slice(&1u64.to_be_bytes());
    frame[9..11].copy_from_slice(&0u16.to_be_bytes());
    frame[11..13].copy_from_slice(&(MAX_GOSSIP_PAGES + 1).to_be_bytes());
    assert!(r.insert(&frame).is_none());
}
