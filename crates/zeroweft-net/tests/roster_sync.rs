use std::net::IpAddr;

use rand_core::OsRng;
use zeroweft_core::{
    derive_node_ipv4, derive_node_ipv6, Identity, NodeCert, RosterBuilder, RosterEntry,
    RosterError, RosterVerifier,
};
use zeroweft_net::{EndpointCache, PeerTable};

#[test]
fn peer_table_sync_from_roster_cert_verify_and_cache_persistence() {
    let admin = Identity::generate(&mut OsRng);
    let local = Identity::generate(&mut OsRng);
    let peer_a = Identity::generate(&mut OsRng);
    let peer_b = Identity::generate(&mut OsRng);

    // 1. NodeCert verification.
    let valid_cert =
        NodeCert::sign(&admin, peer_a.node_id(), "alpha".into(), 1_000, 2_000).unwrap();
    let expired_cert =
        NodeCert::sign(&admin, peer_b.node_id(), "beta".into(), 1_000, 1_200).unwrap();
    assert!(PeerTable::verify_peer_cert(
        &valid_cert,
        &admin.node_id(),
        &peer_a.node_id(),
        1_500
    ));
    // Wrong expected node_id fails.
    assert!(!PeerTable::verify_peer_cert(
        &valid_cert,
        &admin.node_id(),
        &peer_b.node_id(),
        1_500
    ));
    // Expired cert fails.
    assert!(!PeerTable::verify_peer_cert(
        &expired_cert,
        &admin.node_id(),
        &peer_b.node_id(),
        1_500
    ));

    // 2. SignedRoster sync automatically registers derived IPv4 + IPv6 peers.
    let entries = vec![
        RosterEntry::simple(local.node_id(), "self".into()),
        RosterEntry::simple(peer_a.node_id(), "alpha".into()),
        RosterEntry::simple(peer_b.node_id(), "beta".into()),
    ];
    let (meta, pages) = RosterBuilder::build_pages(3, 1_500, &entries, &admin).unwrap();

    let mut table = PeerTable::new(&local, Vec::new());
    let mut verifier = RosterVerifier::new(admin.node_id());
    let added = table
        .sync_from_roster(&pages, &meta, 1_500, &mut verifier)
        .unwrap();
    assert_eq!(added.len(), 2, "local node should be skipped");
    assert_eq!(
        table.route_by_dst_ip(IpAddr::V4(derive_node_ipv4(&peer_a.node_id()))),
        Some(peer_a.node_id())
    );
    assert_eq!(
        table.route_by_dst_ip(IpAddr::V6(derive_node_ipv6(&peer_b.node_id()))),
        Some(peer_b.node_id())
    );

    // 3. Persist last_roster_version in EndpointCache across restarts.
    let dir = std::env::temp_dir().join(format!("zw-roster-cache-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let cache_path = dir.join("node.endpoints");
    let mut cache = EndpointCache::new();
    cache.set_last_roster_version(meta.version);
    cache.save(&cache_path).unwrap();

    let reloaded = EndpointCache::load(&cache_path).unwrap();
    assert_eq!(reloaded.get_last_roster_version(), Some(3));
    let mut restarted_verifier = RosterVerifier::with_last_version(
        admin.node_id(),
        reloaded.get_last_roster_version().unwrap(),
    );
    assert_eq!(
        table.sync_from_roster(&pages, &meta, 1_500, &mut restarted_verifier),
        Err(RosterError::StaleVersion {
            current: 3,
            incoming: 3
        })
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn roster_sync_enforces_accept_routes_safety_and_applies_acls() {
    let admin = Identity::generate(&mut OsRng);
    let local = Identity::generate(&mut OsRng);
    let peer = Identity::generate(&mut OsRng);

    let entries = vec![RosterEntry {
        node_id: peer.node_id(),
        name: "gw".into(),
        advertised_routes: vec![
            "192.168.50.0/24".into(),
            "0.0.0.0/0".into(),
            "127.0.0.0/8".into(),
            "169.254.0.0/16".into(),
            "::/0".into(),
            "fe80::/10".into(),
        ],
        acl_rules: vec!["tcp:22".into(), "deny:any".into()],
    }];
    let (meta, pages) = RosterBuilder::build_pages(1, 2_000, &entries, &admin).unwrap();

    // Default accept_routes = false: routes ignored, ACLs still applied.
    let mut table_closed = PeerTable::new(&local, Vec::new());
    let mut verifier_closed = RosterVerifier::new(admin.node_id());
    table_closed
        .sync_from_roster(&pages, &meta, 2_000, &mut verifier_closed)
        .unwrap();
    assert_eq!(
        table_closed.route_by_dst_ip("192.168.50.10".parse().unwrap()),
        None
    );
    assert!(table_closed.all_accepted_routes().is_empty());
    assert_eq!(
        table_closed.get(&peer.node_id()).unwrap().acl_rules.len(),
        2
    );

    // Opt-in accept_routes = true: only safe prefix installed; dangerous prefixes dropped.
    let mut table_open = PeerTable::new_with_options(&local, Vec::new(), true);
    let mut verifier_open = RosterVerifier::new(admin.node_id());
    table_open
        .sync_from_roster(&pages, &meta, 2_000, &mut verifier_open)
        .unwrap();
    assert_eq!(
        table_open.route_by_dst_ip("192.168.50.10".parse().unwrap()),
        Some(peer.node_id())
    );
    assert_eq!(
        table_open.all_accepted_routes(),
        ["192.168.50.0/24".parse().unwrap()].into_iter().collect()
    );
}
