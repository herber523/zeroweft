//! Minimal zero-dependency stateless L3/L4 packet filter (ACL) for `zeroweft-net`.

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
            if pkt.len() < 40 {
                return None;
            }
            let proto = match pkt[6] {
                6 => AclProto::Tcp,
                17 => AclProto::Udp,
                58 => AclProto::Icmp,
                _ => AclProto::Any,
            };
            let dst_port = match proto {
                AclProto::Tcp | AclProto::Udp if pkt.len() >= 44 => {
                    Some(u16::from_be_bytes([pkt[42], pkt[43]]))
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
/// When `rules` is empty, defaults to allow-all for backwards compatibility.
/// When non-empty, first matching rule wins; unmatched packets are dropped.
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
}
