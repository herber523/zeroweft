use std::net::{IpAddr, Ipv4Addr};

use zeroweft_core::Identity;
use zeroweft_net::{is_upnp_mapping_ok, validate_ssdp_location, EndpointCache};

#[test]
fn ssdp_location_validation_blocks_ssrf() {
    let gw = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
    assert_eq!(
        validate_ssdp_location("http://192.168.1.1:5000/desc.xml", gw),
        Some(("192.168.1.1:5000".to_string(), "/desc.xml".to_string()))
    );
    // Mismatched responder IP.
    assert_eq!(
        validate_ssdp_location("http://192.168.1.254:5000/desc.xml", gw),
        None
    );
    // External public IP.
    let public = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
    assert_eq!(
        validate_ssdp_location("http://8.8.8.8:80/desc.xml", public),
        None
    );
    // Loopback.
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert_eq!(
        validate_ssdp_location("http://127.0.0.1:8080/desc.xml", lo),
        None
    );
    // Link-local.
    let ll = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
    assert_eq!(
        validate_ssdp_location("http://169.254.169.254/latest/meta-data", ll),
        None
    );
    // Non-HTTP scheme and hostname (DNS rebinding).
    assert_eq!(
        validate_ssdp_location("https://192.168.1.1:5000/desc.xml", gw),
        None
    );
    assert_eq!(
        validate_ssdp_location("http://router.local:5000/desc.xml", gw),
        None
    );
}

#[test]
fn upnp_mapping_status_rejects_errors_and_soap_faults() {
    assert!(is_upnp_mapping_ok(
        "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n<u:AddPortMappingResponse/>"
    ));
    assert!(!is_upnp_mapping_ok(
        "HTTP/1.1 500 Internal Server Error\r\n\r\n<s:Fault><faultstring>UPnPError</faultstring></s:Fault>"
    ));
    assert!(!is_upnp_mapping_ok(
        "HTTP/1.1 200 OK\r\n\r\n<s:Envelope><s:Body><s:Fault/></s:Body></s:Envelope>"
    ));
    assert!(!is_upnp_mapping_ok(
        "HTTP/1.1 200 OK\r\n\r\n<UPnPError><errorCode>718</errorCode></UPnPError>"
    ));
}

#[test]
fn endpoint_cache_persists_last_hs_ts() {
    let dir = std::env::temp_dir().join(format!("zeroweft-cache-ts-{}", std::process::id()));
    let path = dir.join("node.endpoints");
    let peer = Identity::generate(&mut rand_core::OsRng).node_id();
    let addr = "203.0.113.7:51877".parse().unwrap();

    let mut cache = EndpointCache::new();
    cache.set(peer, addr);
    cache.set_last_hs_ts(peer, 1_700_000_000_000_000_123);
    cache.save(&path).unwrap();

    let loaded = EndpointCache::load(&path).unwrap();
    assert_eq!(loaded.get(&peer), Some(addr));
    assert_eq!(
        loaded.get_last_hs_ts(&peer),
        Some(1_700_000_000_000_000_123)
    );

    let _ = std::fs::remove_dir_all(&dir);
}
