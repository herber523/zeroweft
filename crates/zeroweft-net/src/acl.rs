//! Minimal zero-dependency stateless L3/L4 packet filter (ACL) for `zeroweft-net`.
//!
//! # Rule grammar
//!
//! Rules are written as compact strings (e.g. in roster entries) and parsed
//! by [`parse_acl_rule`]:
//!
//! ```text
//! rule   := [action ":"] proto [":" port]
//! action := "allow" | "deny"          (default: "allow"; case-sensitive)
//! proto  := "tcp" | "udp" | "icmp" | "any"   (case-insensitive)
//! port   := 1..=65535                 (destination port; 0 is invalid)
//! ```
//!
//! Examples: `tcp:22`, `allow:udp:53`, `deny:tcp:23`, `icmp`, `any`,
//! `deny:any`. Leading/trailing whitespace is trimmed; interior whitespace
//! is not allowed. Anything else (unknown protocol, port 0 or >65535,
//! missing port after `:`) parses to `None`.
//!
//! Semantics notes:
//! - `port` matches the L4 *destination* port of TCP/UDP packets. A port on
//!   an `icmp` rule never matches (ICMP has no ports), and a port on an
//!   `any` rule only matches TCP/UDP packets to that port.
//! - `icmp` covers both ICMPv4 (proto 1) and ICMPv6 (next-header 58).
//! - Unparseable rules are dropped by callers that collect rules with
//!   `filter_map(parse_acl_rule)` (e.g. roster sync). If *every* configured
//!   rule is unparseable, the resulting list is empty — see the allow-all
//!   default below. Operators should validate rule strings before signing
//!   them into a roster.
//!
//! # Evaluation and the empty-rules default
//!
//! [`allow_packet`] evaluates rules in order; the first matching rule wins
//! and unmatched packets are dropped (so a trailing `deny:any` is implicit,
//! and an explicit final `allow:any` opts back into allow-all). Packets that
//! cannot be inspected (truncated, IPv6 fragments, excessive extension
//! headers) fail closed when any rule is present.
//!
//! **An empty rule list allows all traffic.** This is a deliberate
//! backwards-compatible default: peers configured without ACLs (static
//! config, dynamically admitted cert peers) are unrestricted at L4, relying
//! on `allowed_ips` source checks and session authentication. It is *not* a
//! deny-by-default posture — to restrict a peer, configure at least one
//! rule (e.g. `allow:tcp:443` alone drops everything else).

use serde::{Deserialize, Serialize};

/// Protocol selector for an [`AclRule`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AclProto {
    Tcp,
    Udp,
    Icmp,
    Any,
}

/// Stateless per-peer inbound ACL rule evaluated before writing decrypted packets to TUN.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct AclRule {
    pub proto: AclProto,
    pub port: Option<u16>,
    pub allow: bool,
}

/// Parses a compact roster ACL rule string into an [`AclRule`].
///
/// Grammar: `[allow:|deny:] (tcp|udp|icmp|any) [:port]`, defaulting to
/// `allow` (see module docs for full grammar and semantics). Returns `None`
/// for any malformed rule; callers collecting rules via `filter_map` drop
/// such rules silently, which can turn a fully-invalid rule set into the
/// empty allow-all default.
pub fn parse_acl_rule(s: &str) -> Option<AclRule> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (allow, rest) = if let Some(r) = s.strip_prefix("allow:") {
        (true, r)
    } else if let Some(r) = s.strip_prefix("deny:") {
        (false, r)
    } else {
        (true, s)
    };
    let (proto_str, port) = match rest.split_once(':') {
        Some((p, port_str)) => {
            let port = port_str.parse::<u16>().ok()?;
            if port == 0 {
                return None;
            }
            (p, Some(port))
        }
        None => (rest, None),
    };
    let proto = match proto_str.to_ascii_lowercase().as_str() {
        "tcp" => AclProto::Tcp,
        "udp" => AclProto::Udp,
        "icmp" => AclProto::Icmp,
        "any" => AclProto::Any,
        _ => return None,
    };
    Some(AclRule { proto, port, allow })
}

/// Extracts `(proto, dst_port)` from a raw IPv4 or IPv6 L3 packet.
pub fn inspect_l3_packet(pkt: &[u8]) -> Option<(AclProto, Option<u16>)> {
    let first = *pkt.first()?;
    match first >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = usize::from(first & 0x0f) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let proto = match pkt[9] {
                6 => AclProto::Tcp,
                17 => AclProto::Udp,
                1 => AclProto::Icmp,
                _ => AclProto::Any,
            };
            let dst_port = match proto {
                AclProto::Tcp | AclProto::Udp if pkt.len() >= ihl + 4 => {
                    Some(u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]))
                }
                _ => None,
            };
            Some((proto, dst_port))
        }
        6 => {
            const MAX_IPV6_EXT_HEADERS: usize = 8;
            if pkt.len() < 40 {
                return None;
            }
            let mut next_hdr = pkt[6];
            let mut offset = 40usize;
            for _ in 0..MAX_IPV6_EXT_HEADERS {
                match next_hdr {
                    // Hop-by-Hop (0), Routing (43), Destination Options (60)
                    0 | 43 | 60 => {
                        if pkt.len() < offset + 2 {
                            return None;
                        }
                        let ext_len = (usize::from(pkt[offset + 1]) + 1) * 8;
                        if pkt.len() < offset + ext_len {
                            return None;
                        }
                        next_hdr = pkt[offset];
                        offset += ext_len;
                    }
                    // Fragment (44): fail closed when ACL rules inspect L4 ports.
                    44 => return None,
                    _ => break,
                }
            }
            // Exceeded extension header depth bound without reaching an L4 header.
            if matches!(next_hdr, 0 | 43 | 44 | 60) {
                return None;
            }
            let proto = match next_hdr {
                6 => AclProto::Tcp,
                17 => AclProto::Udp,
                58 => AclProto::Icmp,
                _ => AclProto::Any,
            };
            let dst_port = match proto {
                AclProto::Tcp | AclProto::Udp if pkt.len() >= offset + 4 => {
                    Some(u16::from_be_bytes([pkt[offset + 2], pkt[offset + 3]]))
                }
                _ => None,
            };
            Some((proto, dst_port))
        }
        _ => None,
    }
}

/// Evaluates ordered ACL rules against a raw L3 packet.
///
/// When `rules` is empty, defaults to allow-all for backwards compatibility
/// (see module docs — this is not deny-by-default). When non-empty, first
/// matching rule wins; unmatched and uninspectable packets are dropped.
pub fn allow_packet(rules: &[AclRule], pkt: &[u8]) -> bool {
    if rules.is_empty() {
        return true;
    }
    let Some((proto, dst_port)) = inspect_l3_packet(pkt) else {
        return false;
    };
    for rule in rules {
        let proto_match = rule.proto == AclProto::Any || rule.proto == proto;
        let port_match = rule.port.is_none() || rule.port == dst_port;
        if proto_match && port_match {
            return rule.allow;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_l4(proto: u8, dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 24];
        pkt[0] = 0x45;
        pkt[9] = proto;
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt
    }

    fn ipv6_l4(next_hdr: u8, dst_port: u16) -> Vec<u8> {
        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x60;
        pkt[6] = next_hdr;
        pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
        pkt
    }

    #[test]
    fn empty_rules_allow_all_for_backwards_compat() {
        assert!(allow_packet(&[], &ipv4_l4(6, 22)));
        assert!(allow_packet(&[], &ipv6_l4(17, 53)));
        assert!(allow_packet(&[], &ipv4_l4(1, 0)));
    }

    #[test]
    fn tcp_udp_icmp_port_filtering() {
        let rules = vec![
            AclRule {
                proto: AclProto::Tcp,
                port: Some(443),
                allow: true,
            },
            AclRule {
                proto: AclProto::Udp,
                port: Some(4445),
                allow: true,
            },
            AclRule {
                proto: AclProto::Icmp,
                port: None,
                allow: true,
            },
            AclRule {
                proto: AclProto::Any,
                port: None,
                allow: false,
            },
        ];

        assert!(allow_packet(&rules, &ipv4_l4(6, 443)));
        assert!(!allow_packet(&rules, &ipv4_l4(6, 22)));
        assert!(allow_packet(&rules, &ipv6_l4(17, 4445)));
        assert!(!allow_packet(&rules, &ipv6_l4(17, 53)));
        assert!(allow_packet(&rules, &ipv4_l4(1, 0)));
        assert!(allow_packet(&rules, &ipv6_l4(58, 0)));
    }

    #[test]
    fn ipv6_extension_headers_walk_and_drop_fragments() {
        let rules = vec![
            AclRule {
                proto: AclProto::Tcp,
                port: Some(443),
                allow: true,
            },
            AclRule {
                proto: AclProto::Any,
                port: None,
                allow: false,
            },
        ];

        // Hop-by-Hop (0, 8 bytes) -> TCP dst port 443: allowed.
        let mut hbh = vec![0u8; 40 + 8 + 4];
        hbh[0] = 0x60;
        hbh[6] = 0; // Hop-by-Hop
        hbh[40] = 6; // next header = TCP
        hbh[41] = 0; // (0 + 1) * 8 = 8 bytes
        hbh[50..52].copy_from_slice(&443u16.to_be_bytes());
        assert!(allow_packet(&rules, &hbh));

        // Same Hop-by-Hop -> TCP dst port 22: denied.
        hbh[50..52].copy_from_slice(&22u16.to_be_bytes());
        assert!(!allow_packet(&rules, &hbh));

        // Fragment header (44): fail closed when ACL rules are active.
        let mut frag = vec![0u8; 40 + 8 + 4];
        frag[0] = 0x60;
        frag[6] = 44; // Fragment
        frag[40] = 6; // next header = TCP
        assert!(!allow_packet(&rules, &frag));

        // More than 8 chained extension headers: fail closed.
        let mut chain = vec![0u8; 40 + 9 * 8 + 4];
        chain[0] = 0x60;
        chain[6] = 60; // Destination Options
        for i in 0..8 {
            chain[40 + i * 8] = 60;
            chain[40 + i * 8 + 1] = 0;
        }
        chain[40 + 8 * 8] = 6; // TCP after 9th header
        assert!(!allow_packet(&rules, &chain));
    }

    #[test]
    fn ipv4_options_and_malformed_packets_fail_closed() {
        let rules = vec![AclRule {
            proto: AclProto::Tcp,
            port: Some(8443),
            allow: true,
        }];

        // IPv4 with 4-byte IP options (IHL = 6 -> 24-byte header) followed by TCP dst port 8443.
        let mut with_opts = vec![0u8; 28];
        with_opts[0] = 0x46;
        with_opts[9] = 6;
        with_opts[26..28].copy_from_slice(&8443u16.to_be_bytes());
        assert!(allow_packet(&rules, &with_opts));

        // Same packet with wrong port: denied.
        with_opts[26..28].copy_from_slice(&22u16.to_be_bytes());
        assert!(!allow_packet(&rules, &with_opts));

        // Truncated IPv4 / invalid IHL / truncated IPv6 / unknown IP version fail closed.
        assert!(!allow_packet(&rules, &[0x45; 10]));
        assert!(!allow_packet(&rules, &[0x44; 24]));
        assert!(!allow_packet(&rules, &[0x60; 20]));
        assert!(!allow_packet(&rules, &[0x30; 40]));
        assert!(!allow_packet(&rules, &[]));
    }
}
