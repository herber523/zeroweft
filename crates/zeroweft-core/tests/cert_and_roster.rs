use rand_core::OsRng;
use zeroweft_core::{
    DelegationCert, Identity, NodeCert, RosterBuilder, RosterEntry, RosterError, RosterMeta,
    RosterPage, RosterVerifier, CLOCK_SKEW_ALLOWANCE_SECS, MAX_CERT_FUTURE_SKEW_SECS,
    MAX_DELEGATED_CERT_LIFETIME_SECS, MAX_ROSTER_PAGE_BYTES,
};

#[test]
fn node_cert_sign_verify_expiry_and_tamper() {
    let admin = Identity::generate(&mut OsRng);
    let other = Identity::generate(&mut OsRng);
    let node = Identity::generate(&mut OsRng).node_id();

    let cert = NodeCert::sign(&admin, node, "laptop-m4".to_string(), 1_000, 2_000).unwrap();
    assert!(cert.verify(&admin.node_id(), 1_500));
    assert!(!cert.verify(&other.node_id(), 1_500));
    // Expired beyond the clock-skew allowance.
    assert!(!cert.verify(&admin.node_id(), 2_000 + CLOCK_SKEW_ALLOWANCE_SECS));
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
        .map(|i| {
            RosterEntry::simple(
                Identity::generate(&mut OsRng).node_id(),
                format!("node-{i:02}-prod"),
            )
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
        .map(|i| {
            RosterEntry::simple(
                Identity::generate(&mut OsRng).node_id(),
                format!("node-{i:02}-prod"),
            )
        })
        .collect();
    dup_entries.push(RosterEntry::simple(dup_node, "first".to_string()));
    dup_entries.push(RosterEntry::simple(dup_node, "second".to_string()));
    let (dup_meta, dup_pages) = RosterBuilder::build_pages(1, 1_000, &dup_entries, &admin).unwrap();
    assert_eq!(
        verifier.verify_and_assemble_at(&dup_meta, &dup_pages, 1_000),
        Err(RosterError::DuplicateNode(dup_node))
    );
    assert_eq!(verifier.current_version(), None);

    // 3. Future timestamp beyond 120s skew rejected.
    let valid_entries = vec![RosterEntry::simple(dup_node, "ok".to_string())];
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

#[test]
fn delegated_cert_stays_valid_past_15m_window_and_expires_after_7_days() {
    let admin = Identity::generate(&mut OsRng);
    let enroll_key = Identity::generate(&mut OsRng);
    let node_id = Identity::generate(&mut OsRng).node_id();
    let issued_at = 1_700_000_000u64;
    let delegation_expires = issued_at + 900; // 15 minutes

    let delegation = DelegationCert::sign(
        &admin,
        [1u8; 16],
        enroll_key.node_id(),
        "edge-node".to_string(),
        issued_at,
        delegation_expires,
    )
    .unwrap();

    // Enrollment-time check enforces the 15-minute window.
    assert!(delegation.verify(&admin.node_id(), issued_at + 60));
    assert!(!delegation.verify(
        &admin.node_id(),
        delegation_expires + CLOCK_SKEW_ALLOWANCE_SECS
    ));
    assert!(delegation.verify_signature(&admin.node_id()));

    // NodeCert issued inside the 15-minute window with a 7-day lifetime.
    let cert_issued = issued_at + 300;
    let cert = NodeCert::sign(
        &enroll_key,
        node_id,
        "edge-node".to_string(),
        cert_issued,
        issued_at + MAX_DELEGATED_CERT_LIFETIME_SECS,
    )
    .unwrap();

    // Still valid at issued_at + 3 days (long after the 15-minute delegation window closed).
    assert!(cert.verify_delegated(&admin.node_id(), &delegation, issued_at + 3 * 86_400));
    // Expires at 7 days.
    assert!(!cert.verify_delegated(
        &admin.node_id(),
        &delegation,
        issued_at + MAX_DELEGATED_CERT_LIFETIME_SECS + CLOCK_SKEW_ALLOWANCE_SECS
    ));

    // Cert issued AFTER the 15-minute delegation window (+ clock skew) is rejected.
    let late_cert = NodeCert::sign(
        &enroll_key,
        node_id,
        "edge-node".to_string(),
        delegation_expires + MAX_CERT_FUTURE_SKEW_SECS + 1,
        issued_at + MAX_DELEGATED_CERT_LIFETIME_SECS,
    )
    .unwrap();
    assert!(!late_cert.verify_delegated(
        &admin.node_id(),
        &delegation,
        delegation_expires + MAX_CERT_FUTURE_SKEW_SECS + 10
    ));

    // Cert exceeding 7-day lifetime from delegation.issued_at is rejected.
    let too_long_cert = NodeCert::sign(
        &enroll_key,
        node_id,
        "edge-node".to_string(),
        cert_issued,
        issued_at + MAX_DELEGATED_CERT_LIFETIME_SECS + 1,
    )
    .unwrap();
    assert!(!too_long_cert.verify_delegated(&admin.node_id(), &delegation, cert_issued + 10));
}

#[test]
fn delegated_cert_issued_30s_after_delegation_verifies_3_days_later() {
    let admin = Identity::generate(&mut OsRng);
    let enroll_key = Identity::generate(&mut OsRng);
    let node_id = Identity::generate(&mut OsRng).node_id();
    let delegation_issued = 1_700_000_000u64;
    let delegation = DelegationCert::sign(
        &admin,
        [2u8; 16],
        enroll_key.node_id(),
        "mac-laptop".to_string(),
        delegation_issued,
        delegation_issued + 900,
    )
    .unwrap();

    // Simulate human paste delay of 30s; cap expires_at to delegation.issued_at + 7d.
    let join_now = delegation_issued + 30;
    let cert = NodeCert::sign(
        &enroll_key,
        node_id,
        delegation.name.clone(),
        join_now.max(delegation.issued_at),
        delegation
            .issued_at
            .saturating_add(MAX_DELEGATED_CERT_LIFETIME_SECS),
    )
    .unwrap();
    assert!(cert.verify_delegated(&admin.node_id(), &delegation, join_now + 3 * 86_400));
    assert!(!cert.verify_delegated(
        &admin.node_id(),
        &delegation,
        delegation.issued_at + MAX_DELEGATED_CERT_LIFETIME_SECS + CLOCK_SKEW_ALLOWANCE_SECS
    ));

    // Also allow small clock skew where joining node clock is slightly behind admin.
    let skewed_cert = NodeCert::sign(
        &enroll_key,
        node_id,
        delegation.name.clone(),
        delegation_issued - 5,
        delegation
            .issued_at
            .saturating_add(MAX_DELEGATED_CERT_LIFETIME_SECS),
    )
    .unwrap();
    assert!(skewed_cert.verify_delegated(&admin.node_id(), &delegation, delegation_issued));
}

#[test]
fn roster_v2_routes_and_acls_roundtrip_and_page_limit() {
    let admin = Identity::generate(&mut OsRng);
    let entries = vec![
        RosterEntry {
            node_id: Identity::generate(&mut OsRng).node_id(),
            name: "gateway".to_string(),
            advertised_routes: vec!["192.168.10.0/24".to_string(), "fd7a:1::/48".to_string()],
            acl_rules: vec!["tcp:22".to_string(), "icmp".to_string()],
        },
        RosterEntry::simple(
            Identity::generate(&mut OsRng).node_id(),
            "laptop".to_string(),
        ),
    ];
    let (meta, pages) = RosterBuilder::build_pages(1, 1_700_000_000, &entries, &admin).unwrap();
    for page in &pages {
        let raw = page.encode();
        assert!(raw.len() <= MAX_ROSTER_PAGE_BYTES);
        assert_eq!(raw[0], 3, "extended page uses type=3");
        let dec = RosterPage::decode(&raw).unwrap();
        assert_eq!(dec, *page);
    }
    let mut verifier = RosterVerifier::new(admin.node_id());
    let assembled = verifier
        .verify_and_assemble_at(&meta, &pages, 1_700_000_000)
        .unwrap();
    assert_eq!(assembled, entries);

    // Pure-empty pages stay on v0.3.x type=2 for strict backwards compatibility.
    let simple = vec![RosterEntry::simple(
        Identity::generate(&mut OsRng).node_id(),
        "plain".to_string(),
    )];
    let (_, simple_pages) = RosterBuilder::build_pages(2, 1_700_000_000, &simple, &admin).unwrap();
    assert_eq!(simple_pages[0].encode()[0], 2);
}

#[test]
fn clock_skew_allowance_window() {
    let admin = Identity::generate(&mut OsRng);
    let node = Identity::generate(&mut OsRng).node_id();
    let cert = NodeCert::sign(&admin, node, "skew".to_string(), 10_000, 20_000).unwrap();
    // Local clock behind issuer: issued_at in the future, within allowance.
    assert!(cert.verify(&admin.node_id(), 10_000 - CLOCK_SKEW_ALLOWANCE_SECS));
    assert!(!cert.verify(&admin.node_id(), 10_000 - CLOCK_SKEW_ALLOWANCE_SECS - 1));
    // Local clock ahead: past expiry, within allowance.
    assert!(cert.verify(&admin.node_id(), 20_000 + CLOCK_SKEW_ALLOWANCE_SECS - 1));
    assert!(!cert.verify(&admin.node_id(), 20_000 + CLOCK_SKEW_ALLOWANCE_SECS));

    let delegation =
        DelegationCert::sign(&admin, [7u8; 16], node, "skew".to_string(), 10_000, 10_900).unwrap();
    assert!(delegation.verify(&admin.node_id(), 10_900 + CLOCK_SKEW_ALLOWANCE_SECS - 1));
    assert!(!delegation.verify(&admin.node_id(), 10_900 + CLOCK_SKEW_ALLOWANCE_SECS));
    assert!(delegation.verify(&admin.node_id(), 10_000 - CLOCK_SKEW_ALLOWANCE_SECS));
    assert!(!delegation.verify(&admin.node_id(), 10_000 - CLOCK_SKEW_ALLOWANCE_SECS - 1));
}
