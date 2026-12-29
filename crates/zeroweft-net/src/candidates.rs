//! Local host NIC candidate enumeration and priority deduplication/capping.

use std::net::{IpAddr, SocketAddr};

use crate::discovery::MAX_ANNOUNCEMENT_ADDRS;

/// Maximum number of local host interface candidates included alongside reflexive/UPnP addresses.
pub const MAX_HOST_CANDIDATES: usize = 4;

/// Returns `true` if `ip` is eligible to be advertised as a host candidate.
///
/// Excludes loopback, unspecified, link-local, and zeroweft's own virtual IP ranges
/// (`100.64.0.0/10` and `fd7a::/16`).
pub fn is_usable_host_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
            !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local() && !is_cgnat
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            let is_link_local = (s[0] & 0xffc0) == 0xfe80;
            let is_zw_ula = s[0] == 0xfd7a;
            !v6.is_loopback() && !v6.is_unspecified() && !is_link_local && !is_zw_ula
        }
    }
}

/// Enumerates up to `max_host` deduplicated local host interface `SocketAddr`s bound to `port`.
pub fn collect_host_candidates(port: u16, max_host: usize) -> Vec<SocketAddr> {
    if port == 0 || max_host == 0 {
        return Vec::new();
    }
    let Ok(ifaces) = getifaddrs::getifaddrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        let Some(ip) = iface.address.ip_addr() else {
            continue;
        };
        if !is_usable_host_ip(ip) {
            continue;
        }
        let addr = SocketAddr::new(ip, port);
        if !out.contains(&addr) {
            out.push(addr);
            if out.len() >= max_host {
                break;
            }
        }
    }
    out
}

/// Merges candidate endpoints in priority order (`host`, `explicit`, `reflexive`, `upnp`)
/// while reserving slots for `reflexive` (and distinct `upnp`) so WAN-reachable addresses
/// are never evicted when capping at [`MAX_ANNOUNCEMENT_ADDRS`] (8).
pub fn merge_candidates(
    reflexive: Option<SocketAddr>,
    upnp: Option<SocketAddr>,
    explicit: &[SocketAddr],
    host: &[SocketAddr],
) -> Vec<SocketAddr> {
    let mut reserved: Vec<SocketAddr> = Vec::with_capacity(2);
    if let Some(r) = reflexive {
        reserved.push(r);
    }
    if let Some(u) = upnp {
        if !reserved.contains(&u) {
            reserved.push(u);
        }
    }

    let max_local = MAX_ANNOUNCEMENT_ADDRS.saturating_sub(reserved.len());
    let mut out = Vec::with_capacity(MAX_ANNOUNCEMENT_ADDRS);

    for addr in host.iter().copied().chain(explicit.iter().copied()) {
        if out.len() >= max_local {
            break;
        }
        if !out.contains(&addr) && !reserved.contains(&addr) {
            out.push(addr);
        }
    }
    for addr in reserved {
        if out.len() >= MAX_ANNOUNCEMENT_ADDRS {
            break;
        }
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}
