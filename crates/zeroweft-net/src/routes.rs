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
/// Rejects default and split-default routes (`prefix_len < 2`, including
/// `0.0.0.0/0`, `0.0.0.0/1`, `128.0.0.0/1`, `::/0`, `::/1`, `8000::/1`),
/// loopback, link-local, multicast, unspecified, and IPv4 broadcast ranges.
pub fn is_safe_routable_cidr(net: IpNet) -> bool {
    if net.prefix_len() < 2 {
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
                || broadcast.is_multicast()
                || broadcast.is_broadcast())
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

/// Firewall mark applied to zeroweft's UDP socket on Linux exit-node clients to prevent routing loops.
/// Uses `0x5A570` ("ZW") to avoid colliding with WireGuard's default `0x51820`.
pub const EXIT_NODE_FWMARK: u32 = 0x5A570;

/// Policy routing table ID used on Linux exit-node clients (matches zeroweft's port `51877`).
pub const EXIT_NODE_ROUTE_TABLE: u32 = 51877;

/// Linux `ip rule` priority keeping `main` table non-default routes above the exit-node rule.
pub const EXIT_NODE_MAIN_RULE_PRIORITY: u32 = 32764;

/// Linux `ip rule` priority routing unmarked traffic through `EXIT_NODE_ROUTE_TABLE`.
pub const EXIT_NODE_FWMARK_RULE_PRIORITY: u32 = 32765;

/// Mesh virtual IPv4 CIDR masqueraded by Linux exit-node gateways.
pub const MESH_IPV4_CIDR: &str = "100.64.0.0/10";

/// Returns `true` if `ip` is a globally routable public IP (not private, CGNAT/mesh,
/// ULA, loopback, link-local, unspecified, multicast, broadcast, documentation,
/// benchmark, NAT64, discard-only, or reserved).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64; // 100.64.0.0/10
            let is_benchmark = o[0] == 198 && (o[1] & 0xfe) == 18; // 198.18.0.0/15
            let is_test_net_1 = o[0] == 192 && o[1] == 0 && o[2] == 2; // 192.0.2.0/24
            let is_test_net_2 = o[0] == 198 && o[1] == 51 && o[2] == 100; // 198.51.100.0/24
            let is_test_net_3 = o[0] == 203 && o[1] == 0 && o[2] == 113; // 203.0.113.0/24
            let is_reserved = o[0] >= 240; // 240.0.0.0/4 (incl. broadcast)
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || o[0] == 0
                || is_cgnat
                || is_benchmark
                || is_test_net_1
                || is_test_net_2
                || is_test_net_3
                || is_reserved)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            let s = v6.segments();
            let is_ula = (s[0] & 0xfe00) == 0xfc00; // fc00::/7 (covers fd7a:115c:a1e0::/48)
            let is_link_local = (s[0] & 0xffc0) == 0xfe80; // fe80::/10
            let is_doc = s[0] == 0x2001 && s[1] == 0x0db8; // 2001:db8::/32
            let is_nat64 = s[0] == 0x0064 && s[1] == 0xff9b && s[2..6] == [0, 0, 0, 0]; // 64:ff9b::/96
            let is_discard = s[0] == 0x0100 && s[1..4] == [0, 0, 0]; // 100::/64
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || is_ula
                || is_link_local
                || is_doc
                || is_nat64
                || is_discard)
        }
    }
}

/// Returns `true` if `ip` is a globally routable public IPv4 address.
///
/// Used by the IPv4-only exit-node data plane so public IPv6 traffic is not
/// silently routed without IPv6 NAT/policy routes.
pub fn is_public_ipv4(ip: IpAddr) -> bool {
    ip.is_ipv4() && is_public_ip(ip)
}

/// Builds the ordered `(program, args)` commands for Linux exit-node client policy routing.
///
/// Follows WireGuard/wg-quick policy routing (IPv4-only):
/// - `ip rule add table main suppress_prefixlength 0 priority 32764` so local LAN /
///   connected subnet / pinned `/32` host routes in `main` always win.
/// - `ip rule add not fwmark 0x5a570 table 51877 priority 32765`
/// - `ip route replace default dev <tun> table 51877`
///
/// Teardown (`add = false`) removes the route and both rules in reverse order.
pub fn linux_exit_client_commands(tun_name: &str, add: bool) -> Vec<(&'static str, Vec<String>)> {
    let action = if add { "add" } else { "del" };
    let fwmark = format!("{EXIT_NODE_FWMARK:#x}");
    let table = EXIT_NODE_ROUTE_TABLE.to_string();
    let main_prio = EXIT_NODE_MAIN_RULE_PRIORITY.to_string();
    let fwmark_prio = EXIT_NODE_FWMARK_RULE_PRIORITY.to_string();
    let main_rule = vec![
        "rule".to_string(),
        action.to_string(),
        "table".to_string(),
        "main".to_string(),
        "suppress_prefixlength".to_string(),
        "0".to_string(),
        "priority".to_string(),
        main_prio,
    ];
    let fwmark_rule = vec![
        "rule".to_string(),
        action.to_string(),
        "not".to_string(),
        "fwmark".to_string(),
        fwmark,
        "table".to_string(),
        table.clone(),
        "priority".to_string(),
        fwmark_prio,
    ];
    let route = vec![
        "route".to_string(),
        if add { "replace" } else { "del" }.to_string(),
        "default".to_string(),
        "dev".to_string(),
        tun_name.to_string(),
        "table".to_string(),
        table,
    ];
    if add {
        vec![("ip", main_rule), ("ip", fwmark_rule), ("ip", route)]
    } else {
        vec![("ip", route), ("ip", fwmark_rule), ("ip", main_rule)]
    }
}

/// Builds a Linux `/32` host pin command in the `main` table via the original gateway.
pub fn linux_host_pin_cmd(
    ip: IpAddr,
    original_gateway: IpAddr,
    add: bool,
) -> Option<(&'static str, Vec<String>)> {
    let (IpAddr::V4(ep), IpAddr::V4(gw)) = (ip, original_gateway) else {
        return None;
    };
    Some((
        "ip",
        vec![
            "route".to_string(),
            if add { "replace" } else { "del" }.to_string(),
            format!("{ep}/32"),
            "via".to_string(),
            gw.to_string(),
            "table".to_string(),
            "main".to_string(),
        ],
    ))
}

/// Builds a macOS host pin command (`-host <ip> <gw>`) via the original gateway.
pub fn macos_host_pin_cmd(
    exit_endpoint: IpAddr,
    original_gateway: IpAddr,
    add: bool,
) -> Option<(&'static str, Vec<String>)> {
    let action = if add { "add" } else { "delete" };
    match (exit_endpoint, original_gateway) {
        (IpAddr::V4(ep), IpAddr::V4(gw)) => Some((
            "route",
            vec![
                "-n".to_string(),
                action.to_string(),
                "-host".to_string(),
                ep.to_string(),
                gw.to_string(),
            ],
        )),
        (IpAddr::V6(ep), IpAddr::V6(gw)) => Some((
            "route",
            vec![
                "-n".to_string(),
                action.to_string(),
                "-inet6".to_string(),
                "-host".to_string(),
                ep.to_string(),
                gw.to_string(),
            ],
        )),
        _ => None,
    }
}

/// Parses the default IPv4 gateway from `ip -4 route show default` output on Linux.
pub fn parse_linux_default_gateway(output: &str) -> Option<IpAddr> {
    for line in output.lines() {
        let mut parts = line.split_whitespace();
        while let Some(tok) = parts.next() {
            if tok == "via" {
                if let Some(ip_str) = parts.next() {
                    if let Ok(ip) = ip_str.parse::<IpAddr>() {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

/// Deduplicates `exit_endpoint` and auxiliary relay/discovery IPv4 addresses while preserving order.
pub fn dedup_pinned_ipv4s(exit_endpoint: Option<IpAddr>, extra_pins: &[IpAddr]) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for ip in exit_endpoint.into_iter().chain(extra_pins.iter().copied()) {
        if is_public_ipv4(ip) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// Builds the ordered `(program, args)` commands for macOS exit-node client split default routes
/// (`0.0.0.0/1` and `128.0.0.0/1`) plus an optional endpoint `/32` pin via the original gateway.
pub fn macos_exit_client_commands(
    tun_name: &str,
    exit_endpoint: Option<IpAddr>,
    original_gateway: Option<IpAddr>,
    add: bool,
) -> Vec<(&'static str, Vec<String>)> {
    let action = if add { "add" } else { "delete" };
    let mut cmds = Vec::with_capacity(3);
    let pin_cmd = match (exit_endpoint, original_gateway) {
        (Some(ep), Some(gw)) => macos_host_pin_cmd(ep, gw, add),
        _ => None,
    };

    let lower = (
        "route",
        vec![
            "-n".to_string(),
            action.to_string(),
            "-net".to_string(),
            "0.0.0.0/1".to_string(),
            "-interface".to_string(),
            tun_name.to_string(),
        ],
    );
    let upper = (
        "route",
        vec![
            "-n".to_string(),
            action.to_string(),
            "-net".to_string(),
            "128.0.0.0/1".to_string(),
            "-interface".to_string(),
            tun_name.to_string(),
        ],
    );

    if add {
        if let Some(pin) = pin_cmd {
            cmds.push(pin);
        }
        cmds.push(lower);
        cmds.push(upper);
    } else {
        cmds.push(lower);
        cmds.push(upper);
        if let Some(pin) = pin_cmd {
            cmds.push(pin);
        }
    }
    cmds
}

/// Builds the `iptables -t nat -C ...` check command for Linux exit-node masquerading.
pub fn linux_nat_check_args(tun_name: &str) -> (&'static str, Vec<String>) {
    (
        "iptables",
        vec![
            "-t",
            "nat",
            "-C",
            "POSTROUTING",
            "-s",
            MESH_IPV4_CIDR,
            "!",
            "-o",
            tun_name,
            "-j",
            "MASQUERADE",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    )
}

/// Builds the `iptables -t nat -A/-D ...` rule command for Linux exit-node masquerading.
pub fn linux_nat_rule_args(tun_name: &str, add: bool) -> (&'static str, Vec<String>) {
    (
        "iptables",
        vec![
            "-t",
            "nat",
            if add { "-A" } else { "-D" },
            "POSTROUTING",
            "-s",
            MESH_IPV4_CIDR,
            "!",
            "-o",
            tun_name,
            "-j",
            "MASQUERADE",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    )
}

/// Builds the ordered `(program, args)` plan for Linux exit-node gateway setup or teardown.
pub fn linux_exit_server_commands(tun_name: &str, add: bool) -> Vec<(&'static str, Vec<String>)> {
    if add {
        vec![
            (
                "sysctl",
                vec!["-w".to_string(), "net.ipv4.ip_forward=1".to_string()],
            ),
            linux_nat_rule_args(tun_name, true),
        ]
    } else {
        vec![linux_nat_rule_args(tun_name, false)]
    }
}

/// Parses the default gateway IP from `route -n get default` output on macOS.
pub fn parse_macos_default_gateway(output: &str) -> Option<IpAddr> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("gateway:") {
            if let Ok(ip) = rest.trim().parse::<IpAddr>() {
                return Some(ip);
            }
        }
    }
    None
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_command(prog: &str, args: &[String]) -> bool {
    match std::process::Command::new(prog).args(args).status() {
        Ok(status) if status.success() => true,
        Ok(status) => {
            tracing::warn!(
                prog,
                ?args,
                ?status,
                "exit-node OS command returned non-zero"
            );
            false
        }
        Err(e) => {
            tracing::warn!(prog, ?args, error = %e, "failed to invoke exit-node OS command");
            false
        }
    }
}

/// Best-effort sets `SO_MARK` (`0x5A570`) on the tunnel UDP socket on Linux so
/// encapsulated exit-node packets bypass policy routing table `51877`.
pub fn apply_exit_node_socket_mark(socket: &tokio::net::UdpSocket) -> bool {
    #[cfg(target_os = "linux")]
    {
        use nix::sys::socket::{setsockopt, sockopt};
        match setsockopt(socket, sockopt::Mark, &EXIT_NODE_FWMARK) {
            Ok(()) => {
                tracing::info!(fwmark = EXIT_NODE_FWMARK, "applied SO_MARK to UDP socket");
                true
            }
            Err(e) => {
                tracing::warn!(
                    fwmark = EXIT_NODE_FWMARK,
                    error = %e,
                    "failed to apply SO_MARK to UDP socket; exit-node routing may loop without root/CAP_NET_ADMIN"
                );
                false
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        false
    }
}

/// Manages OS-level IPv4 exit-node client routes and Linux exit-node NAT masquerade rules.
/// Never instantiated in `MockTun` unit tests; cleans up automatically on drop.
pub struct ExitNodeManager {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    tun_name: String,
    client_active: bool,
    server_active: bool,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pinned_ips: Vec<IpAddr>,
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    original_gateway: Option<IpAddr>,
    #[cfg(target_os = "linux")]
    nat_rule_added: bool,
    #[cfg(target_os = "linux")]
    ip_forward_was_disabled: bool,
}

impl ExitNodeManager {
    pub fn new(tun_name: String) -> Self {
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        let _ = tun_name;
        Self {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            tun_name,
            client_active: false,
            server_active: false,
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            pinned_ips: Vec::new(),
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            original_gateway: None,
            #[cfg(target_os = "linux")]
            nat_rule_added: false,
            #[cfg(target_os = "linux")]
            ip_forward_was_disabled: false,
        }
    }

    /// Installs loop-free OS routes directing default IPv4 internet traffic through `tun_name`.
    /// Also pins `exit_endpoint` and any auxiliary relay/discovery IPv4s (`aux_pins`) as `/32`
    /// host routes via the original default gateway on both Linux and macOS.
    /// Fails closed: rolls back any partial rules/routes and returns `Err` on failure.
    pub fn enable_client(
        &mut self,
        exit_endpoint: Option<IpAddr>,
        aux_pins: &[IpAddr],
    ) -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let to_pin = dedup_pinned_ipv4s(exit_endpoint, aux_pins);
            let original_gateway = if !to_pin.is_empty() {
                std::process::Command::new("ip")
                    .args(["-4", "route", "show", "default"])
                    .output()
                    .ok()
                    .and_then(|o| String::from_utf8(o.stdout).ok())
                    .and_then(|s| parse_linux_default_gateway(&s))
            } else {
                None
            };
            self.original_gateway = original_gateway;
            self.client_active = true;
            if let Some(gw) = original_gateway {
                for ip in to_pin {
                    if let Some((prog, args)) = linux_host_pin_cmd(ip, gw, true) {
                        if !run_command(prog, &args) {
                            self.cleanup();
                            return Err(std::io::Error::other(format!(
                                "Linux exit-node pin failed: {prog} {}",
                                args.join(" ")
                            )));
                        }
                        self.pinned_ips.push(ip);
                    }
                }
            }
            let cmds = linux_exit_client_commands(&self.tun_name, true);
            for (prog, args) in &cmds {
                if !run_command(prog, args) {
                    self.cleanup();
                    return Err(std::io::Error::other(format!(
                        "Linux exit-node command failed: {prog} {}",
                        args.join(" ")
                    )));
                }
            }
            tracing::info!(
                tun = %self.tun_name,
                fwmark = %format!("{EXIT_NODE_FWMARK:#x}"),
                table = EXIT_NODE_ROUTE_TABLE,
                pinned = self.pinned_ips.len(),
                "exit-node client enabled (IPv4-only; tunnel UDP uses fwmark)"
            );
            Ok(())
        }
        #[cfg(target_os = "macos")]
        {
            let Some(ep) = exit_endpoint else {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "refusing to install macOS exit-node split routes without a known exit endpoint IP",
                ));
            };
            let original_gateway = std::process::Command::new("route")
                .args(["-n", "get", "default"])
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(|s| parse_macos_default_gateway(&s));
            let Some(gw) = original_gateway else {
                return Err(std::io::Error::other(
                    "could not determine macOS default gateway for exit-node endpoint pin",
                ));
            };
            self.original_gateway = Some(gw);
            self.client_active = true;
            let to_pin = dedup_pinned_ipv4s(Some(ep), aux_pins);
            for ip in to_pin {
                if let Some((prog, args)) = macos_host_pin_cmd(ip, gw, true) {
                    if !run_command(prog, &args) {
                        self.cleanup();
                        return Err(std::io::Error::other(format!(
                            "macOS exit-node pin failed: {prog} {}",
                            args.join(" ")
                        )));
                    }
                    self.pinned_ips.push(ip);
                }
            }
            let cmds = macos_exit_client_commands(&self.tun_name, None, None, true);
            for (prog, args) in &cmds {
                if !run_command(prog, args) {
                    self.cleanup();
                    return Err(std::io::Error::other(format!(
                        "macOS exit-node command failed: {prog} {}",
                        args.join(" ")
                    )));
                }
            }
            tracing::info!(
                tun = %self.tun_name,
                endpoint = %ep,
                pinned = self.pinned_ips.len(),
                "macOS exit-node client enabled (IPv4-only split default routes)"
            );
            Ok(())
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = (exit_endpoint, aux_pins);
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "automatic exit-node client routing is unsupported on this platform",
            ))
        }
    }

    /// Adds a `/32` host pin for a roaming exit peer endpoint if not already pinned.
    pub fn update_endpoint_pin(&mut self, new_endpoint: IpAddr) {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            if !self.client_active
                || !is_public_ipv4(new_endpoint)
                || self.pinned_ips.contains(&new_endpoint)
            {
                return;
            }
            let Some(gw) = self.original_gateway else {
                return;
            };
            #[cfg(target_os = "linux")]
            let cmd = linux_host_pin_cmd(new_endpoint, gw, true);
            #[cfg(target_os = "macos")]
            let cmd = macos_host_pin_cmd(new_endpoint, gw, true);
            if let Some((prog, args)) = cmd {
                if run_command(prog, &args) {
                    self.pinned_ips.push(new_endpoint);
                }
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = new_endpoint;
        }
    }

    /// Enables IPv4 forwarding and installs an `iptables` MASQUERADE rule on Linux.
    /// Tracks whether `net.ipv4.ip_forward` was previously `0` so cleanup restores it.
    /// Fails closed: rolls back any partial changes and returns `Err` on failure.
    pub fn enable_server(&mut self) -> std::io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.server_active = true;
            let was_zero = std::fs::read_to_string("/proc/sys/net/ipv4/ip_forward")
                .is_ok_and(|s| s.trim() == "0");
            if !run_command(
                "sysctl",
                &["-w".to_string(), "net.ipv4.ip_forward=1".to_string()],
            ) {
                self.cleanup();
                return Err(std::io::Error::other(
                    "failed to enable net.ipv4.ip_forward=1 (requires root/CAP_NET_ADMIN)",
                ));
            }
            if was_zero {
                self.ip_forward_was_disabled = true;
            }
            let (check_prog, check_args) = linux_nat_check_args(&self.tun_name);
            let already_present = std::process::Command::new(check_prog)
                .args(&check_args)
                .status()
                .is_ok_and(|s| s.success());
            if already_present {
                tracing::info!(tun = %self.tun_name, "iptables MASQUERADE rule already present");
                return Ok(());
            }
            let (add_prog, add_args) = linux_nat_rule_args(&self.tun_name, true);
            if run_command(add_prog, &add_args) {
                self.nat_rule_added = true;
                Ok(())
            } else {
                self.cleanup();
                Err(std::io::Error::other(
                    "failed to install iptables MASQUERADE rule (requires iptables and root/CAP_NET_ADMIN)",
                ))
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "automatic exit-node NAT masquerading is only supported on Linux",
            ))
        }
    }

    /// Cleans up any OS routes, NAT rules, and `ip_forward` changes made by this manager.
    pub fn cleanup(&mut self) {
        if self.client_active {
            #[cfg(target_os = "linux")]
            {
                for (prog, args) in &linux_exit_client_commands(&self.tun_name, false) {
                    let _ = run_command(prog, args);
                }
                if let Some(gw) = self.original_gateway {
                    for ip in self.pinned_ips.drain(..) {
                        if let Some((prog, args)) = linux_host_pin_cmd(ip, gw, false) {
                            let _ = run_command(prog, &args);
                        }
                    }
                }
            }
            #[cfg(target_os = "macos")]
            {
                for (prog, args) in &macos_exit_client_commands(&self.tun_name, None, None, false) {
                    let _ = run_command(prog, args);
                }
                if let Some(gw) = self.original_gateway {
                    for ip in self.pinned_ips.drain(..) {
                        if let Some((prog, args)) = macos_host_pin_cmd(ip, gw, false) {
                            let _ = run_command(prog, &args);
                        }
                    }
                }
            }
            self.client_active = false;
        }
        if self.server_active {
            #[cfg(target_os = "linux")]
            {
                if self.nat_rule_added {
                    let (prog, args) = linux_nat_rule_args(&self.tun_name, false);
                    let _ = run_command(prog, &args);
                    self.nat_rule_added = false;
                }
                if self.ip_forward_was_disabled {
                    let _ = run_command(
                        "sysctl",
                        &["-w".to_string(), "net.ipv4.ip_forward=0".to_string()],
                    );
                    self.ip_forward_was_disabled = false;
                }
            }
            self.server_active = false;
        }
    }
}

impl Drop for ExitNodeManager {
    fn drop(&mut self) {
        if self.client_active || self.server_active {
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
            "0.0.0.0/1",
            "128.0.0.0/1",
            "::/0",
            "::/1",
            "8000::/1",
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

    #[test]
    fn is_public_ip_classifies_mesh_private_and_global_addrs() {
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(is_public_ip(ip), "expected public: {public}");
        }
        for non_public in [
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.5",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "198.51.100.1",
            "203.0.113.10",
            "240.0.0.1",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "169.254.1.2",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fe80::1",
            "fd7a:115c:a1e0::1",
            "fc00::1",
            "ff02::1",
            "2001:db8::1",
            "64:ff9b::1.1.1.1",
            "100::1",
        ] {
            let ip: IpAddr = non_public.parse().unwrap();
            assert!(!is_public_ip(ip), "expected non-public: {non_public}");
        }
        assert!(is_public_ipv4("1.1.1.1".parse().unwrap()));
        assert!(!is_public_ipv4("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn linux_exit_client_commands_setup_and_teardown() {
        let up = linux_exit_client_commands("zw0", true);
        assert_eq!(
            up,
            vec![
                (
                    "ip",
                    vec![
                        "rule",
                        "add",
                        "table",
                        "main",
                        "suppress_prefixlength",
                        "0",
                        "priority",
                        "32764"
                    ]
                    .into_iter()
                    .map(String::from)
                    .collect()
                ),
                (
                    "ip",
                    vec![
                        "rule", "add", "not", "fwmark", "0x5a570", "table", "51877", "priority",
                        "32765"
                    ]
                    .into_iter()
                    .map(String::from)
                    .collect()
                ),
                (
                    "ip",
                    vec!["route", "replace", "default", "dev", "zw0", "table", "51877"]
                        .into_iter()
                        .map(String::from)
                        .collect()
                ),
            ]
        );

        let down = linux_exit_client_commands("zw0", false);
        assert_eq!(
            down,
            vec![
                (
                    "ip",
                    vec!["route", "del", "default", "dev", "zw0", "table", "51877"]
                        .into_iter()
                        .map(String::from)
                        .collect()
                ),
                (
                    "ip",
                    vec![
                        "rule", "del", "not", "fwmark", "0x5a570", "table", "51877", "priority",
                        "32765"
                    ]
                    .into_iter()
                    .map(String::from)
                    .collect()
                ),
                (
                    "ip",
                    vec![
                        "rule",
                        "del",
                        "table",
                        "main",
                        "suppress_prefixlength",
                        "0",
                        "priority",
                        "32764"
                    ]
                    .into_iter()
                    .map(String::from)
                    .collect()
                ),
            ]
        );
    }

    #[test]
    fn host_pin_commands_and_dedup_for_linux_and_macos() {
        let ep: IpAddr = "93.184.216.34".parse().unwrap();
        let relay: IpAddr = "1.1.1.1".parse().unwrap();
        let gw: IpAddr = "192.168.1.1".parse().unwrap();

        let pins = dedup_pinned_ipv4s(Some(ep), &[relay, ep, "192.168.1.50".parse().unwrap()]);
        assert_eq!(pins, vec![ep, relay]);

        assert_eq!(
            linux_host_pin_cmd(relay, gw, true),
            Some((
                "ip",
                vec![
                    "route",
                    "replace",
                    "1.1.1.1/32",
                    "via",
                    "192.168.1.1",
                    "table",
                    "main"
                ]
                .into_iter()
                .map(String::from)
                .collect()
            ))
        );
        assert_eq!(
            linux_host_pin_cmd(relay, gw, false),
            Some((
                "ip",
                vec![
                    "route",
                    "del",
                    "1.1.1.1/32",
                    "via",
                    "192.168.1.1",
                    "table",
                    "main"
                ]
                .into_iter()
                .map(String::from)
                .collect()
            ))
        );
        assert_eq!(
            macos_host_pin_cmd(relay, gw, true),
            Some((
                "route",
                vec!["-n", "add", "-host", "1.1.1.1", "192.168.1.1"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            ))
        );
        assert_eq!(
            macos_host_pin_cmd(relay, gw, false),
            Some((
                "route",
                vec!["-n", "delete", "-host", "1.1.1.1", "192.168.1.1"]
                    .into_iter()
                    .map(String::from)
                    .collect()
            ))
        );
        assert_eq!(
            parse_linux_default_gateway("default via 192.168.1.1 dev eth0 proto dhcp\n"),
            Some(gw)
        );
    }

    #[test]
    fn linux_exit_server_nat_commands_setup_and_teardown() {
        let check = linux_nat_check_args("zw0");
        assert_eq!(
            check,
            (
                "iptables",
                vec![
                    "-t",
                    "nat",
                    "-C",
                    "POSTROUTING",
                    "-s",
                    "100.64.0.0/10",
                    "!",
                    "-o",
                    "zw0",
                    "-j",
                    "MASQUERADE"
                ]
                .into_iter()
                .map(String::from)
                .collect()
            )
        );

        let up = linux_exit_server_commands("zw0", true);
        assert_eq!(up.len(), 2);
        assert_eq!(up[0].0, "sysctl");
        assert_eq!(up[0].1, vec!["-w", "net.ipv4.ip_forward=1"]);
        assert_eq!(up[1], linux_nat_rule_args("zw0", true));

        let down = linux_exit_server_commands("zw0", false);
        assert_eq!(down, vec![linux_nat_rule_args("zw0", false)]);
        assert!(down[0].1.contains(&"-D".to_string()));
    }

    #[test]
    fn macos_exit_client_commands_split_routes_and_endpoint_pin() {
        let ep: IpAddr = "203.0.113.10".parse().unwrap();
        let gw: IpAddr = "192.168.1.1".parse().unwrap();
        let up = macos_exit_client_commands("utun9", Some(ep), Some(gw), true);
        assert_eq!(
            up,
            vec![
                (
                    "route",
                    vec!["-n", "add", "-host", "203.0.113.10", "192.168.1.1"]
                        .into_iter()
                        .map(String::from)
                        .collect()
                ),
                (
                    "route",
                    vec!["-n", "add", "-net", "0.0.0.0/1", "-interface", "utun9"]
                        .into_iter()
                        .map(String::from)
                        .collect()
                ),
                (
                    "route",
                    vec!["-n", "add", "-net", "128.0.0.0/1", "-interface", "utun9"]
                        .into_iter()
                        .map(String::from)
                        .collect()
                ),
            ]
        );

        let down = macos_exit_client_commands("utun9", Some(ep), Some(gw), false);
        assert_eq!(down.len(), 3);
        assert_eq!(down[0].1[1], "delete");
        assert_eq!(down[0].1[3], "0.0.0.0/1");
        assert_eq!(down[1].1[3], "128.0.0.0/1");
        assert_eq!(down[2].1[2], "-host");
        assert_eq!(down[2].1[3], "203.0.113.10");

        let sample = "\
   route to: default
destination: default
       mask: default
    gateway: 192.168.1.1
  interface: en0
";
        assert_eq!(parse_macos_default_gateway(sample), Some(gw));
        assert_eq!(parse_macos_default_gateway("interface: utun9\n"), None);
    }

    #[test]
    fn exit_node_manager_fails_closed_without_endpoint_or_unsupported_os() {
        let mut mgr = ExitNodeManager::new("utun99".to_string());
        #[cfg(target_os = "macos")]
        {
            let err = mgr.enable_client(None, &[]).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
            assert!(!mgr.client_active);

            let srv_err = mgr.enable_server().unwrap_err();
            assert_eq!(srv_err.kind(), std::io::ErrorKind::Unsupported);
            assert!(!mgr.server_active);
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let err = mgr.enable_client(None, &[]).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
            assert!(!mgr.client_active);

            let srv_err = mgr.enable_server().unwrap_err();
            assert_eq!(srv_err.kind(), std::io::ErrorKind::Unsupported);
            assert!(!mgr.server_active);
        }
        let _ = &mut mgr;
    }
}
