//! Safe OS kernel route manager for `accept_routes = true`.
//!
//! Tracks routes installed for the active TUN interface, applies minimal diffs
//! on roster updates, rejects dangerous prefixes (default, loopback, link-local,
//! multicast, unspecified, broadcast), and cleans up installed routes on drop.

use std::collections::BTreeSet;
use std::net::IpAddr;

use ipnet::IpNet;

/// Returns `true` only if `net` is safe to install into the host routing table.
///
/// Rejects default routes (`0.0.0.0/0`, `::/0`), loopback, link-local,
/// multicast, unspecified, and IPv4 broadcast ranges.
pub fn is_safe_routable_cidr(net: IpNet) -> bool {
    if net.prefix_len() == 0 {
        return false;
    }
    match net {
        IpNet::V4(v4) => {
            let network = v4.network();
            let broadcast = v4.broadcast();
            let o = network.octets();
            let b = broadcast.octets();
            // Reject unspecified / 0.0.0.0/8, loopback 127.0.0.0/8,
            // link-local 169.254.0.0/16, multicast 224.0.0.0/4, broadcast 255.255.255.255.
            !(o[0] == 0
                || o[0] == 127
                || (o[0] == 169 && o[1] == 254)
                || network.is_multicast()
                || network.is_broadcast()
                || network.is_unspecified()
                || network.is_loopback()
                || network.is_link_local()
                || b[0] == 127
                || (b[0] == 169 && b[1] == 254)
                || broadcast.is_multicast())
        }
        IpNet::V6(v6) => {
            let network = v6.network();
            if network.is_unspecified() || network.is_loopback() || network.is_multicast() {
                return false;
            }
            // Reject link-local fe80::/10.
            let seg0 = network.segments()[0];
            if (seg0 & 0xffc0) == 0xfe80 {
                return false;
            }
            // Reject IPv4-mapped unsafe addresses.
            if let Some(mapped) = network.to_ipv4_mapped() {
                let ip = IpAddr::V4(mapped);
                if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                    return false;
                }
                let o = mapped.octets();
                if o[0] == 169 && o[1] == 254 {
                    return false;
                }
            }
            true
        }
    }
}

/// Builds the platform-specific `(program, args)` to add/replace or delete a route.
/// Returns `None` on platforms where automatic kernel route management is a no-op.
pub fn route_command_args(
    net: IpNet,
    tun_name: &str,
    add: bool,
) -> Option<(&'static str, Vec<String>)> {
    let cidr = net.to_string();
    #[cfg(target_os = "linux")]
    {
        let action = if add { "replace" } else { "del" };
        Some((
            "ip",
            vec![
                "route".to_string(),
                action.to_string(),
                cidr,
                "dev".to_string(),
                tun_name.to_string(),
            ],
        ))
    }
    #[cfg(target_os = "macos")]
    {
        let action = if add { "add" } else { "delete" };
        Some((
            "route",
            vec![
                "-n".to_string(),
                action.to_string(),
                "-net".to_string(),
                cidr,
                "-interface".to_string(),
                tun_name.to_string(),
            ],
        ))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (cidr, tun_name, add);
        None
    }
}

/// Manages OS kernel routes installed for a single TUN interface and removes them on drop.
pub struct RouteManager {
    tun_name: String,
    installed: BTreeSet<IpNet>,
}

impl RouteManager {
    pub fn new(tun_name: String) -> Self {
        Self {
            tun_name,
            installed: BTreeSet::new(),
        }
    }

    pub fn installed(&self) -> &BTreeSet<IpNet> {
        &self.installed
    }

    /// Synchronizes installed OS routes to match `desired` (filtering unsafe CIDRs first).
    pub fn sync(&mut self, desired: &BTreeSet<IpNet>) {
        let safe_desired: BTreeSet<IpNet> = desired
            .iter()
            .copied()
            .filter(|&net| is_safe_routable_cidr(net))
            .collect();

        let to_remove: Vec<IpNet> = self.installed.difference(&safe_desired).copied().collect();
        for net in to_remove {
            self.apply_route(net, false);
            self.installed.remove(&net);
        }

        let to_add: Vec<IpNet> = safe_desired.difference(&self.installed).copied().collect();
        for net in to_add {
            if self.apply_route(net, true) {
                self.installed.insert(net);
            }
        }
    }

    /// Removes every route currently tracked by this manager.
    pub fn cleanup(&mut self) {
        let existing: Vec<IpNet> = self.installed.iter().copied().collect();
        for net in existing {
            self.apply_route(net, false);
        }
        self.installed.clear();
    }

    fn apply_route(&self, net: IpNet, add: bool) -> bool {
        let Some((prog, args)) = route_command_args(net, &self.tun_name, add) else {
            tracing::warn!(cidr = %net, "automatic OS route sync is unsupported on this platform; skipping");
            return false;
        };
        match std::process::Command::new(prog).args(&args).status() {
            Ok(status) if status.success() => true,
            Ok(status) => {
                tracing::warn!(prog, ?args, ?status, "OS route command returned non-zero");
                false
            }
            Err(e) => {
                tracing::warn!(prog, ?args, error = %e, "failed to invoke OS route command");
                false
            }
        }
    }
}

impl Drop for RouteManager {
    fn drop(&mut self) {
        if !self.installed.is_empty() {
            self.cleanup();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_routable_cidr_rejects_dangerous_prefixes() {
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "127.0.0.0/8",
            "127.0.0.1/32",
            "::1/128",
            "169.254.0.0/16",
            "169.254.1.0/24",
            "fe80::/10",
            "fe80::1/128",
            "224.0.0.0/4",
            "ff00::/8",
            "0.0.0.0/32",
            "::/128",
            "255.255.255.255/32",
        ] {
            let net: IpNet = bad.parse().unwrap();
            assert!(!is_safe_routable_cidr(net), "should reject {bad}");
        }

        for good in [
            "10.0.0.0/24",
            "192.168.10.0/24",
            "172.16.5.0/24",
            "100.64.0.5/32",
            "fd7a:1234::/48",
            "2001:db8::/32",
        ] {
            let net: IpNet = good.parse().unwrap();
            assert!(is_safe_routable_cidr(net), "should accept {good}");
        }
    }

    #[test]
    fn route_command_args_format_matches_platform() {
        let net: IpNet = "192.168.10.0/24".parse().unwrap();
        let cmd = route_command_args(net, "utun9", true);
        #[cfg(target_os = "linux")]
        assert_eq!(
            cmd,
            Some((
                "ip",
                vec!["route", "replace", "192.168.10.0/24", "dev", "utun9"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            ))
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            cmd,
            Some((
                "route",
                vec![
                    "-n",
                    "add",
                    "-net",
                    "192.168.10.0/24",
                    "-interface",
                    "utun9"
                ]
                .into_iter()
                .map(String::from)
                .collect()
            ))
        );
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        assert!(cmd.is_none());
    }
}
