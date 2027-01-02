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

/// Firewall mark applied to zeroweft's UDP socket on Linux exit-node clients to prevent routing loops.
pub const EXIT_NODE_FWMARK: u32 = 0x51820;

/// Policy routing table ID used on Linux exit-node clients.
pub const EXIT_NODE_ROUTE_TABLE: u32 = 51820;

/// Mesh virtual IPv4 CIDR masqueraded by Linux exit-node gateways.
pub const MESH_IPV4_CIDR: &str = "100.64.0.0/10";

/// Returns `true` if `ip` is a globally routable public IP (not private, CGNAT/mesh,
/// ULA, loopback, link-local, unspecified, multicast, or broadcast).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0xc0) == 64; // 100.64.0.0/10
            !(v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || o[0] == 0
                || is_cgnat)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7 (covers fd7a:115c:a1e0::/48)
            let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || is_ula
                || is_link_local)
        }
    }
}

/// Builds the ordered `(program, args)` commands for Linux exit-node client policy routing.
///
/// Setup (`add = true`) adds `ip rule not fwmark 0x51820 table 51820` and installs
/// `default dev <tun> table 51820`. Teardown (`add = false`) removes route then rule.
pub fn linux_exit_client_commands(tun_name: &str, add: bool) -> Vec<(&'static str, Vec<String>)> {
    let fwmark = format!("{EXIT_NODE_FWMARK:#x}");
    let table = EXIT_NODE_ROUTE_TABLE.to_string();
    let rule = vec![
        "rule".to_string(),
        if add { "add" } else { "del" }.to_string(),
        "not".to_string(),
        "fwmark".to_string(),
        fwmark,
        "table".to_string(),
        table.clone(),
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
        vec![("ip", rule), ("ip", route)]
    } else {
        vec![("ip", route), ("ip", rule)]
    }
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
        (Some(IpAddr::V4(ep)), Some(IpAddr::V4(gw))) => Some((
            "route",
            vec![
                "-n".to_string(),
                action.to_string(),
                "-host".to_string(),
                ep.to_string(),
                gw.to_string(),
            ],
        )),
        (Some(IpAddr::V6(ep)), Some(IpAddr::V6(gw))) => Some((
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

/// Best-effort sets `SO_MARK` (`0x51820`) on the tunnel UDP socket on Linux so
/// encapsulated exit-node packets bypass policy routing table `51820`.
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

/// Manages OS-level exit-node client routes and Linux exit-node NAT masquerade rules.
/// Never instantiated in `MockTun` unit tests; cleans up automatically on drop.
pub struct ExitNodeManager {
    tun_name: String,
    client_active: bool,
    server_active: bool,
    pinned_endpoint: Option<IpAddr>,
    original_gateway: Option<IpAddr>,
    #[cfg(target_os = "linux")]
    nat_rule_added: bool,
}

impl ExitNodeManager {
    pub fn new(tun_name: String) -> Self {
        Self {
            tun_name,
            client_active: false,
            server_active: false,
            pinned_endpoint: None,
            original_gateway: None,
            #[cfg(target_os = "linux")]
            nat_rule_added: false,
        }
    }

    /// Installs loop-free OS routes directing default internet traffic through `tun_name`.
    pub fn enable_client(&mut self, exit_endpoint: Option<IpAddr>) {
        #[cfg(target_os = "linux")]
        {
            let _ = exit_endpoint;
            let cmds = linux_exit_client_commands(&self.tun_name, true);
            let mut ok = true;
            for (prog, args) in &cmds {
                if !run_command(prog, args) {
                    ok = false;
                }
            }
            self.client_active = true;
            if !ok {
                tracing::warn!(
                    tun = %self.tun_name,
                    "Linux exit-node client policy routing partially failed (requires root/CAP_NET_ADMIN)"
                );
            }
        }
        #[cfg(target_os = "macos")]
        {
            let original_gateway = std::process::Command::new("route")
                .args(["-n", "get", "default"])
                .output()
                .ok()
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .and_then(|s| parse_macos_default_gateway(&s));
            self.pinned_endpoint = exit_endpoint;
            self.original_gateway = original_gateway;
            let cmds =
                macos_exit_client_commands(&self.tun_name, exit_endpoint, original_gateway, true);
            let mut ok = true;
            for (prog, args) in &cmds {
                if !run_command(prog, args) {
                    ok = false;
                }
            }
            self.client_active = true;
            if !ok {
                tracing::warn!(
                    tun = %self.tun_name,
                    "macOS exit-node client split routes partially failed (requires root/sudo)"
                );
            }
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        {
            let _ = exit_endpoint;
            tracing::warn!("automatic exit-node client routing is unsupported on this platform");
        }
    }

    /// Best-effort enables IPv4 forwarding and installs an `iptables` MASQUERADE rule on Linux.
    pub fn enable_server(&mut self) {
        #[cfg(target_os = "linux")]
        {
            self.server_active = true;
            let _ = run_command(
                "sysctl",
                &["-w".to_string(), "net.ipv4.ip_forward=1".to_string()],
            );
            let (check_prog, check_args) = linux_nat_check_args(&self.tun_name);
            let already_present = std::process::Command::new(check_prog)
                .args(&check_args)
                .status()
                .is_ok_and(|s| s.success());
            if already_present {
                tracing::info!(tun = %self.tun_name, "iptables MASQUERADE rule already present");
                return;
            }
            let (add_prog, add_args) = linux_nat_rule_args(&self.tun_name, true);
            if run_command(add_prog, &add_args) {
                self.nat_rule_added = true;
            } else {
                tracing::warn!(
                    tun = %self.tun_name,
                    "failed to install iptables MASQUERADE rule (requires iptables and root/CAP_NET_ADMIN)"
                );
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            tracing::warn!(
                tun = %self.tun_name,
                "automatic exit-node NAT masquerading is only supported on Linux"
            );
        }
    }

    /// Cleans up any OS routes and NAT rules installed by this manager.
    pub fn cleanup(&mut self) {
        if self.client_active {
            #[cfg(target_os = "linux")]
            for (prog, args) in &linux_exit_client_commands(&self.tun_name, false) {
                let _ = run_command(prog, args);
            }
            #[cfg(target_os = "macos")]
            for (prog, args) in &macos_exit_client_commands(
                &self.tun_name,
                self.pinned_endpoint,
                self.original_gateway,
                false,
            ) {
                let _ = run_command(prog, args);
            }
            self.client_active = false;
        }
        if self.server_active {
            #[cfg(target_os = "linux")]
            if self.nat_rule_added {
                let (prog, args) = linux_nat_rule_args(&self.tun_name, false);
                let _ = run_command(prog, &args);
                self.nat_rule_added = false;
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

    #[test]
    fn is_public_ip_classifies_mesh_private_and_global_addrs() {
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "93.184.216.34",
            "2606:4700:4700::1111",
            "2001:db8::1",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(is_public_ip(ip), "expected public: {public}");
        }
        for non_public in [
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.5",
            "192.168.1.1",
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
        ] {
            let ip: IpAddr = non_public.parse().unwrap();
            assert!(!is_public_ip(ip), "expected non-public: {non_public}");
        }
    }

    #[test]
    fn linux_exit_client_commands_setup_and_teardown() {
        let up = linux_exit_client_commands("zw0", true);
        assert_eq!(
            up,
            vec![
                (
                    "ip",
                    vec!["rule", "add", "not", "fwmark", "0x51820", "table", "51820"]
                        .into_iter()
                        .map(String::from)
                        .collect()
                ),
                (
                    "ip",
                    vec!["route", "replace", "default", "dev", "zw0", "table", "51820"]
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
                    vec!["route", "del", "default", "dev", "zw0", "table", "51820"]
                        .into_iter()
                        .map(String::from)
                        .collect()
                ),
                (
                    "ip",
                    vec!["rule", "del", "not", "fwmark", "0x51820", "table", "51820"]
                        .into_iter()
                        .map(String::from)
                        .collect()
                ),
            ]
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
}
