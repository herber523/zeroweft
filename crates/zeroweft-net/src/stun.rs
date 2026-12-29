//! Minimal zero-dependency RFC 5389 STUN Binding client for discovering the
//! reflexive public `(IP, Port)` directly on the tunnel's bound `UdpSocket`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use tokio::net::UdpSocket;

use crate::tunnel::{normalize_addr, send_udp};

/// Default public STUN servers queried on startup (non-fatal if unreachable).
pub const DEFAULT_STUN_SERVERS: &[&str] = &["stun.l.google.com:19302", "stun.cloudflare.com:3478"];

/// Resolves the STUN server list, honoring comma-separated `ZW_STUN_SERVERS`
/// (used for offline netns/integration tests and self-hosted STUN servers).
pub fn stun_servers_from_env() -> Vec<String> {
    if let Ok(val) = std::env::var("ZW_STUN_SERVERS") {
        let parsed: Vec<String> = val
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect();
        if !parsed.is_empty() {
            return parsed;
        }
    }
    DEFAULT_STUN_SERVERS
        .iter()
        .map(|s| (*s).to_string())
        .collect()
}

/// Default timeout for the initial STUN reflexive-address probe.
pub const DEFAULT_STUN_TIMEOUT: Duration = Duration::from_secs(2);

const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_RESPONSE: u16 = 0x0101;
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Builds a 20-byte RFC 5389 STUN Binding Request.
pub fn build_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE);
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Returns `true` if `buf` has an RFC 5389 STUN header (length >= 20,
/// first two bits == `0b00`, and magic cookie `0x2112A442` at bytes `4..8`).
pub fn is_stun_response(buf: &[u8]) -> bool {
    buf.len() >= 20 && (buf[0] & 0xC0) == 0 && buf[4..8] == STUN_MAGIC_COOKIE
}

/// Extracts the 12-byte transaction ID from a STUN message if `is_stun_response(buf)` holds.
pub fn parse_stun_tx_id(buf: &[u8]) -> Option<[u8; 12]> {
    if !is_stun_response(buf) {
        return None;
    }
    buf[8..20].try_into().ok()
}

/// Parses an RFC 5389 STUN Binding Success Response, preferring `XOR-MAPPED-ADDRESS`
/// and falling back to `MAPPED-ADDRESS`. Returns `None` if invalid or tx_id mismatches.
pub fn parse_binding_response(buf: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if !is_stun_response(buf) || buf[0..2] != STUN_BINDING_RESPONSE.to_be_bytes() {
        return None;
    }
    if &buf[8..20] != expected_tx_id {
        return None;
    }

    let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let end = 20usize.checked_add(msg_len)?.min(buf.len());
    let mut off = 20;
    let mut fallback: Option<SocketAddr> = None;

    while off + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let attr_len = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        off += 4;
        if off + attr_len > end {
            break;
        }
        let val = &buf[off..off + attr_len];
        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Some(addr) = parse_addr_attr(val, true, expected_tx_id) {
                    return Some(addr);
                }
            }
            ATTR_MAPPED_ADDRESS if fallback.is_none() => {
                fallback = parse_addr_attr(val, false, expected_tx_id);
            }
            _ => {}
        }
        // STUN attributes are padded to 4-byte boundaries.
        off += (attr_len + 3) & !3;
    }

    fallback
}

fn parse_addr_attr(val: &[u8], xor: bool, tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 4 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor { raw_port ^ 0x2112 } else { raw_port };

    match family {
        0x01 if val.len() >= 8 => {
            let mut octets = [val[4], val[5], val[6], val[7]];
            if xor {
                for (b, c) in octets.iter_mut().zip(STUN_MAGIC_COOKIE.iter()) {
                    *b ^= *c;
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(octets)), port))
        }
        0x02 if val.len() >= 20 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            if xor {
                for (i, b) in octets.iter_mut().enumerate() {
                    let mask = if i < 4 {
                        STUN_MAGIC_COOKIE[i]
                    } else {
                        tx_id[i - 4]
                    };
                    *b ^= mask;
                }
            }
            Some(normalize_addr(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(octets)),
                port,
            )))
        }
        _ => None,
    }
}

/// Sends a STUN Binding Request from `socket` to each server and waits up to
/// `timeout` for the first valid reflexive `SocketAddr`.
pub async fn discover_reflexive_addr(
    socket: &UdpSocket,
    servers: &[&str],
    timeout: Duration,
) -> Option<SocketAddr> {
    let mut tx_id = [0u8; 12];
    OsRng.fill_bytes(&mut tx_id);
    let req = build_binding_request(tx_id);

    let mut sent_any = false;
    for server in servers {
        if let Ok(addrs) = tokio::net::lookup_host(*server).await {
            for addr in addrs.take(2) {
                if send_udp(socket, &req, addr).await.is_ok() {
                    sent_any = true;
                }
            }
        }
    }
    if !sent_any {
        return None;
    }

    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = [0u8; 512];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        let remaining = deadline - now;
        match tokio::time::timeout(remaining, socket.recv_from(&mut buf)).await {
            Ok(Ok((n, _src))) => {
                if let Some(reflexive) = parse_binding_response(&buf[..n], &tx_id) {
                    return Some(reflexive);
                }
            }
            _ => return None,
        }
    }
}
