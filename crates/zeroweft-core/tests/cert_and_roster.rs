use rand_core::OsRng;
use zeroweft_core::{
    Identity, NodeCert, RosterBuilder, RosterEntry, RosterError, RosterMeta, RosterPage,
    RosterVerifier, MAX_ROSTER_PAGE_BYTES,
};

#[test]
fn node_cert_sign_verify_expiry_and_tamper() {
    let admin = Identity::generate(&mut OsRng);
    let other = Identity::generate(&mut OsRng);
    let node = Identity::generate(&mut OsRng).node_id();

    let cert = NodeCert::sign(&admin, node, "laptop-m4".to_string(), 1_000, 2_000).unwrap();
    assert!(cert.verify(&admin.node_id(), 1_500));
    assert!(!cert.verify(&other.node_id(), 1_500));
    // Expired.
    assert!(!cert.verify(&admin.node_id(), 2_000));
    // Issued too far in the future.
    assert!(!cert.verify(&admin.node_id(), 500));

    let encoded = cert.encode();
    let decoded = NodeCert::decode(&encoded).unwrap();
    assert_eq!(decoded, cert);

    // Tampered name invalidates signature.
    let mut tampered = decoded;
    tampered.name = "evil".to_string();
    assert!(!tampered.verify(&admin.node_id(), 1_500));

    // Name > 32 bytes rejected.
    assert!(NodeCert::sign(&admin, node, "x".repeat(33), 1_000, 2_000).is_err());
}

#[test]
fn signed_roster_multi_page_reconstruction_and_anti_rollback() {
    let admin = Identity::generate(&mut OsRng);
    let wrong_admin = Identity::generate(&mut OsRng);

    // Build 40 entries -> spans multiple pages, each strictly <= 950 bytes.
    let entries: Vec<RosterEntry> = (0..40)
        .map(|i| RosterEntry {
            node_id: Identity::generate(&mut OsRng).node_id(),
            name: format!("node-{i:02}-prod"),
        })
        .collect();

    let (meta_v1, pages_v1) =
        RosterBuilder::build_pages(1, 1_700_000_000, &entries, &admin).unwrap();
    assert!(pages_v1.len() >= 2, "expected multiple pages for 40 peers");
    assert_eq!(usize::from(meta_v1.page_count), pages_v1.len());

    // Roundtrip every meta and page and verify <= 950 B.
    let meta_dec = RosterMeta::decode(&meta_v1.encode()).unwrap();
    assert_eq!(meta_dec, meta_v1);
    let mut pages_dec = Vec::new();
    for page in &pages_v1 {
        let raw = page.encode();
        assert!(
            raw.len() <= MAX_ROSTER_PAGE_BYTES,
            "roster page {} exceeds 950 B: {} B",
            page.page_index,
            raw.len()
        );
        pages_dec.push(RosterPage::decode(&raw).unwrap());
    }

    let mut verifier = RosterVerifier::new(admin.node_id());
    let assembled = verifier.verify_and_assemble(&meta_dec, &pages_dec).unwrap();
    assert_eq!(assembled, entries);
    assert_eq!(verifier.current_version(), Some(1));

    // Anti-rollback rejects equal/older version.
    assert_eq!(
        verifier.verify_and_assemble(&meta_dec, &pages_dec),
        Err(RosterError::StaleVersion {
            current: 1,
            incoming: 1
        })
    );

    // Wrong admin signature rejected.
    let (bad_meta, bad_pages) =
        RosterBuilder::build_pages(2, 1_700_000_001, &entries, &wrong_admin).unwrap();
    assert_eq!(
        verifier.verify_and_assemble(&bad_meta, &bad_pages),
        Err(RosterError::InvalidMetaSignature)
    );

    // Strictly newer v2 succeeds.
    let (meta_v2, pages_v2) =
        RosterBuilder::build_pages(2, 1_700_000_010, &entries[..10], &admin).unwrap();
    let assembled_v2 = verifier.verify_and_assemble(&meta_v2, &pages_v2).unwrap();
    assert_eq!(assembled_v2.len(), 10);
    assert_eq!(verifier.current_version(), Some(2));
}

#[test]
fn roster_verifier_rejects_empty_duplicates_future_ts_and_respects_floor() {
    let admin = Identity::generate(&mut OsRng);

    // 1. page_count == 0 rejected and must not advance version.
    let (empty_meta, empty_pages) = RosterBuilder::build_pages(5, 1_000, &[], &admin).unwrap();
    assert_eq!(empty_meta.page_count, 0);
    let mut verifier = RosterVerifier::new(admin.node_id());
    assert_eq!(
        verifier.verify_and_assemble_at(&empty_meta, &empty_pages, 1_000),
        Err(RosterError::EmptyRoster)
    );
    assert_eq!(verifier.current_version(), None);

    // 2. Duplicate node_id across entries/pages rejected.
    let dup_node = Identity::generate(&mut OsRng).node_id();
    let mut dup_entries: Vec<RosterEntry> = (0..38)
        .map(|i| RosterEntry {
            node_id: Identity::generate(&mut OsRng).node_id(),
            name: format!("node-{i:02}-prod"),
        })
        .collect();
    dup_entries.push(RosterEntry {
        node_id: dup_node,
        name: "first".to_string(),
    });
    dup_entries.push(RosterEntry {
        node_id: dup_node,
        name: "second".to_string(),
    });
    let (dup_meta, dup_pages) = RosterBuilder::build_pages(1, 1_000, &dup_entries, &admin).unwrap();
    assert_eq!(
        verifier.verify_and_assemble_at(&dup_meta, &dup_pages, 1_000),
        Err(RosterError::DuplicateNode(dup_node))
    );
    assert_eq!(verifier.current_version(), None);

    // 3. Future timestamp beyond 120s skew rejected.
    let valid_entries = vec![RosterEntry {
        node_id: dup_node,
        name: "ok".to_string(),
    }];
    let (future_meta, future_pages) =
        RosterBuilder::build_pages(1, 1_200, &valid_entries, &admin).unwrap();
    assert_eq!(
        verifier.verify_and_assemble_at(&future_meta, &future_pages, 1_000),
        Err(RosterError::FutureTimestamp {
            issued_at: 1_200,
            now: 1_000
        })
    );

    // 4. with_last_version enforces persisted anti-rollback floor across restarts.
    let mut seeded = RosterVerifier::with_last_version(admin.node_id(), 10);
    let (v10_meta, v10_pages) =
        RosterBuilder::build_pages(10, 1_000, &valid_entries, &admin).unwrap();
    assert_eq!(
        seeded.verify_and_assemble_at(&v10_meta, &v10_pages, 1_000),
        Err(RosterError::StaleVersion {
            current: 10,
            incoming: 10
        })
    );
    let (v11_meta, v11_pages) =
        RosterBuilder::build_pages(11, 1_000, &valid_entries, &admin).unwrap();
    assert!(seeded
        .verify_and_assemble_at(&v11_meta, &v11_pages, 1_000)
        .is_ok());
    assert_eq!(seeded.current_version(), Some(11));
}
