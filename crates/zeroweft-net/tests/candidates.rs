use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use zeroweft_net::{is_usable_host_ip, merge_candidates, MAX_ANNOUNCEMENT_ADDRS};

#[test]
fn host_ip_filter_excludes_loopback_link_local_and_zeroweft_ranges() {
    // Excluded:
    assert!(!is_usable_host_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(!is_usable_host_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
    assert!(!is_usable_host_ip(IpAddr::V4(Ipv4Addr::new(
        169, 254, 1, 2
    ))));
    assert!(!is_usable_host_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
    assert!(!is_usable_host_ip(IpAddr::V4(Ipv4Addr::new(
        100, 127, 255, 254
    ))));
    assert!(!is_usable_host_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
    assert!(!is_usable_host_ip(IpAddr::V6(Ipv6Addr::UNSPECIFIED)));
    assert!(!is_usable_host_ip(IpAddr::V6("fe80::1".parse().unwrap())));
    assert!(!is_usable_host_ip(IpAddr::V6("fd7a::1".parse().unwrap())));

    // Included:
    assert!(is_usable_host_ip(IpAddr::V4(Ipv4Addr::new(
        192, 168, 1, 10
    ))));
    assert!(is_usable_host_ip(IpAddr::V4(Ipv4Addr::new(10, 140, 0, 2))));
    assert!(is_usable_host_ip(IpAddr::V4(Ipv4Addr::new(34, 80, 1, 2))));
    assert!(is_usable_host_ip(IpAddr::V6(
        "2001:db8::1".parse().unwrap()
    )));
}

#[test]
fn merge_candidates_deduplicates_prioritizes_and_caps_at_8() {
    let rflx: SocketAddr = "34.80.1.2:51877".parse().unwrap();
    let upnp: SocketAddr = "34.80.1.2:51877".parse().unwrap(); // duplicate of reflexive
    let explicit: Vec<SocketAddr> = (1..=5)
        .map(|i| format!("198.51.100.{i}:51877").parse().unwrap())
        .collect();
    let host: Vec<SocketAddr> = (1..=6)
        .map(|i| format!("192.168.1.{i}:51877").parse().unwrap())
        .collect();

    let merged = merge_candidates(Some(rflx), Some(upnp), &explicit, &host);
    assert_eq!(merged.len(), MAX_ANNOUNCEMENT_ADDRS);
    // Priority: host (direct LAN) -> explicit, with reflexive always reserved (duplicate upnp dropped).
    assert_eq!(merged[0], host[0]);
    assert_eq!(merged[5], host[5]);
    assert_eq!(merged[6], explicit[0]);
    assert_eq!(merged[7], rflx);

    // 4 host + 4 explicit + 1 reflexive: reflexive must NEVER be evicted.
    let four_host = &host[..4];
    let four_explicit = &explicit[..4];
    let reserved = merge_candidates(Some(rflx), None, four_explicit, four_host);
    assert_eq!(reserved.len(), MAX_ANNOUNCEMENT_ADDRS);
    assert_eq!(reserved[0], host[0]);
    assert_eq!(reserved[3], host[3]);
    assert_eq!(reserved[4], explicit[0]);
    assert_eq!(reserved[6], explicit[2]);
    assert_eq!(reserved[7], rflx);
    assert!(reserved.contains(&rflx));

    // When room remains, reflexive is included and duplicate upnp is dropped.
    let small = merge_candidates(Some(rflx), Some(upnp), &[], &host[..2]);
    assert_eq!(small, vec![host[0], host[1], rflx]);
}
