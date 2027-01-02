//! Pure safe Rust Split-DNS (`*.zw.internal`) UDP responder (RFC 1035).
//!
//! Resolves only `<name>.zw.internal` A/AAAA queries from a wait-free
//! `tokio::sync::watch<Arc<DnsTable>>` snapshot. External domains receive
//! `REFUSED` (RCODE 5) so system DNS is never intercepted or black-holed.

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tokio::task::JoinHandle;

/// Internal DNS suffix served by the built-in Split-DNS responder.
pub const INTERNAL_DOMAIN: &str = "zw.internal";

/// Default DNS port for Split-DNS listening on the local virtual IPv4.
pub const DEFAULT_DNS_PORT: u16 = 53;

/// TTL (seconds) returned for A and AAAA records.
pub const DNS_TTL_SECS: u32 = 30;

/// Header line identifying Zeroweft-managed resolver files (e.g. macOS `/etc/resolver/zw.internal`).
pub const MANAGED_HEADER: &str = "# Managed by zeroweft";

/// Default macOS scoped resolver file path.
pub const MACOS_RESOLVER_PATH: &str = "/etc/resolver/zw.internal";

const DNS_HEADER_LEN: usize = 12;
const MAX_DNS_UDP_BUF: usize = 1500;
const MAX_LABEL_LEN: usize = 63;
const MAX_NAME_LEN: usize = 255;

const QTYPE_A: u16 = 1;
const QTYPE_AAAA: u16 = 28;
const QCLASS_IN: u16 = 1;

const FLAG_QR: u16 = 0x8000;
const FLAG_OPCODE_MASK: u16 = 0x7800;
const FLAG_AA: u16 = 0x0400;
const FLAG_RD: u16 = 0x0100;

const RCODE_NOERROR: u16 = 0;
const RCODE_NXDOMAIN: u16 = 3;
const RCODE_REFUSED: u16 = 5;

/// Sanitizes a peer or node alias into a strict DNS label (`[a-z0-9-]`, max 63 bytes).
/// Matches `zw hosts` naming rules. Returns `None` if no valid characters remain.
pub fn sanitize_dns_label(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(MAX_LABEL_LEN));
    for ch in raw.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() || lower == '-' {
            out.push(lower);
        }
        if out.len() >= MAX_LABEL_LEN {
            break;
        }
    }
    let trimmed = out.trim_matches('-').to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

/// Immutable snapshot mapping sanitized short hostnames to virtual `(IPv4, IPv6)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsTable {
    entries: HashMap<String, (Ipv4Addr, Ipv6Addr)>,
}

impl DnsTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a host after sanitizing `name`. Returns `false` if the label is invalid.
    pub fn insert(&mut self, name: &str, ipv4: Ipv4Addr, ipv6: Ipv6Addr) -> bool {
        let Some(label) = sanitize_dns_label(name) else {
            return false;
        };
        self.entries.insert(label, (ipv4, ipv6));
        true
    }

    /// Inserts a host only if the sanitized label is not already present.
    /// Returns `false` if the label is invalid or already occupied.
    pub fn insert_if_absent(&mut self, name: &str, ipv4: Ipv4Addr, ipv6: Ipv6Addr) -> bool {
        let Some(label) = sanitize_dns_label(name) else {
            return false;
        };
        if self.entries.contains_key(&label) {
            return false;
        }
        self.entries.insert(label, (ipv4, ipv6));
        true
    }

    pub fn from_entries(entries: impl IntoIterator<Item = (String, Ipv4Addr, Ipv6Addr)>) -> Self {
        let mut table = Self::new();
        for (name, v4, v6) in entries {
            table.insert(&name, v4, v6);
        }
        table
    }

    pub fn get(&self, label: &str) -> Option<(Ipv4Addr, Ipv6Addr)> {
        self.entries.get(label).copied()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

struct ParsedQuery<'a> {
    id: u16,
    rd: bool,
    qname: String,
    qtype: u16,
    qclass: u16,
    question: &'a [u8],
}

/// Parses a standard RFC 1035 UDP DNS query with strict bounds checks.
/// Rejects responses, non-standard opcodes, empty questions, compression pointers
/// in the question name, and truncated/oversized labels without ever panicking.
fn parse_query(pkt: &[u8]) -> Option<ParsedQuery<'_>> {
    if pkt.len() < DNS_HEADER_LEN {
        return None;
    }
    let id = u16::from_be_bytes([pkt[0], pkt[1]]);
    let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
    if flags & FLAG_QR != 0 || flags & FLAG_OPCODE_MASK != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount != 1 {
        return None;
    }

    let mut off = DNS_HEADER_LEN;
    let mut wire_len = 0usize;
    let mut qname = String::new();
    loop {
        let len = usize::from(*pkt.get(off)?);
        off = off.checked_add(1)?;
        if len == 0 {
            wire_len = wire_len.checked_add(1)?;
            if wire_len > MAX_NAME_LEN {
                return None;
            }
            break;
        }
        // Reject compression pointers (0xC0) and invalid label lengths (> 63).
        if len & 0xC0 != 0 || len > MAX_LABEL_LEN {
            return None;
        }
        wire_len = wire_len.checked_add(1 + len)?;
        if wire_len > MAX_NAME_LEN {
            return None;
        }
        let end = off.checked_add(len)?;
        let label = pkt.get(off..end)?;
        if !qname.is_empty() {
            qname.push('.');
        }
        for &b in label {
            if !b.is_ascii() {
                return None;
            }
            qname.push((b as char).to_ascii_lowercase());
        }
        off = end;
    }

    // Read QTYPE (2 bytes) and QCLASS (2 bytes).
    let q_end = off.checked_add(4)?;
    if q_end > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let qclass = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]);

    Some(ParsedQuery {
        id,
        rd: flags & FLAG_RD != 0,
        qname,
        qtype,
        qclass,
        question: &pkt[DNS_HEADER_LEN..q_end],
    })
}

/// Processes a single incoming DNS UDP datagram against `table`.
/// Returns `None` if the packet is malformed or not a standard query.
pub fn handle_query(pkt: &[u8], table: &DnsTable) -> Option<Vec<u8>> {
    let q = parse_query(pkt)?;
    let normalized = q.qname.trim_end_matches('.');

    let (rcode, authoritative, rdata): (u16, bool, Option<(u16, [u8; 16])>) =
        if q.qclass != QCLASS_IN {
            (RCODE_REFUSED, false, None)
        } else if normalized == INTERNAL_DOMAIN {
            (RCODE_NXDOMAIN, true, None)
        } else if let Some(host) = normalized.strip_suffix(".zw.internal") {
            if host.is_empty() || host.contains('.') {
                (RCODE_NXDOMAIN, true, None)
            } else if let Some((v4, v6)) = table.get(host) {
                match q.qtype {
                    QTYPE_A => {
                        let mut buf = [0u8; 16];
                        buf[..4].copy_from_slice(&v4.octets());
                        (RCODE_NOERROR, true, Some((QTYPE_A, buf)))
                    }
                    QTYPE_AAAA => (RCODE_NOERROR, true, Some((QTYPE_AAAA, v6.octets()))),
                    _ => (RCODE_NOERROR, true, None),
                }
            } else {
                (RCODE_NXDOMAIN, true, None)
            }
        } else {
            (RCODE_REFUSED, false, None)
        };

    let ancount: u16 = u16::from(rdata.is_some());
    let mut flags = FLAG_QR | rcode;
    if authoritative {
        flags |= FLAG_AA;
    }
    if q.rd {
        flags |= FLAG_RD;
    }

    let mut resp = Vec::with_capacity(DNS_HEADER_LEN + q.question.len() + 28);
    resp.extend_from_slice(&q.id.to_be_bytes());
    resp.extend_from_slice(&flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    resp.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    resp.extend_from_slice(q.question);

    if let Some((rtype, raw)) = rdata {
        let rdlen: usize = if rtype == QTYPE_A { 4 } else { 16 };
        resp.extend_from_slice(&0xC00Cu16.to_be_bytes()); // pointer to question QNAME
        resp.extend_from_slice(&rtype.to_be_bytes());
        resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
        resp.extend_from_slice(&DNS_TTL_SECS.to_be_bytes());
        resp.extend_from_slice(&(rdlen as u16).to_be_bytes());
        resp.extend_from_slice(&raw[..rdlen]);
    }
    Some(resp)
}

/// Formats the macOS `/etc/resolver/zw.internal` file content.
pub fn format_macos_resolver(listen_addr: SocketAddr) -> String {
    format!(
        "{MANAGED_HEADER}\nnameserver {}\nport {}\n",
        listen_addr.ip(),
        listen_addr.port()
    )
}

/// Writes a Zeroweft-managed resolver file only if `path` does not exist or is
/// already a regular UTF-8 file starting with [`MANAGED_HEADER`].
/// Refuses symlinks (including dangling symlinks), non-regular files,
/// unreadable/non-UTF-8 files, and non-managed files.
pub fn write_managed_resolver_file(path: &Path, content: &str) -> io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Ok(false);
            }
            match std::fs::read_to_string(path) {
                Ok(existing) if existing.starts_with(MANAGED_HEADER) => {}
                Ok(_) | Err(_) => return Ok(false),
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Ok(false),
    }
    std::fs::write(path, content)?;
    Ok(true)
}

/// Removes `path` only if it is a regular file beginning with [`MANAGED_HEADER`].
/// Refuses symlinks and user-managed files without the Zeroweft header.
pub fn remove_managed_file_if_owned(path: &Path) -> io::Result<bool> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(false);
    }
    let content = std::fs::read_to_string(path)?;
    if !content.starts_with(MANAGED_HEADER) {
        return Ok(false);
    }
    std::fs::remove_file(path)?;
    Ok(true)
}

/// Best-effort OS Split-DNS registration guard. Never fails tunnel startup.
/// On macOS, removes `/etc/resolver/zw.internal` on drop ONLY if we wrote it.
/// On Linux, runs `resolvectl revert <iface>` on drop if we registered it.
pub struct SplitDnsOsHook {
    macos_resolver_path: Option<PathBuf>,
    linux_iface_name: Option<String>,
}

impl SplitDnsOsHook {
    /// Registers Split-DNS for `zw.internal` using OS-native hooks when permitted.
    /// Never called in unit tests / `MockTun`.
    pub fn register(iface_name: &str, listen_addr: SocketAddr) -> Self {
        #[cfg(target_os = "macos")]
        {
            let _ = iface_name;
            let path = PathBuf::from(MACOS_RESOLVER_PATH);
            if let Some(parent) = path.parent() {
                if std::fs::create_dir_all(parent).is_err() {
                    tracing::debug!(
                        path = %path.display(),
                        listen = %listen_addr,
                        "split-dns: no write permission for /etc/resolver; continuing without OS hook"
                    );
                    return Self {
                        macos_resolver_path: None,
                        linux_iface_name: None,
                    };
                }
            }
            match write_managed_resolver_file(&path, &format_macos_resolver(listen_addr)) {
                Ok(true) => {
                    tracing::info!(
                        path = %path.display(),
                        listen = %listen_addr,
                        "split-dns: registered macOS resolver for *.zw.internal"
                    );
                    Self {
                        macos_resolver_path: Some(path),
                        linux_iface_name: None,
                    }
                }
                Ok(false) => {
                    tracing::warn!(
                        path = %path.display(),
                        "split-dns: refusing to overwrite existing symlink, unreadable, or unmanaged resolver file"
                    );
                    Self {
                        macos_resolver_path: None,
                        linux_iface_name: None,
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %e,
                        "split-dns: could not write macOS resolver; continuing without OS hook"
                    );
                    Self {
                        macos_resolver_path: None,
                        linux_iface_name: None,
                    }
                }
            }
        }

        #[cfg(target_os = "linux")]
        {
            let ip = listen_addr.ip().to_string();
            let dns_ok = std::process::Command::new("resolvectl")
                .args(["dns", iface_name, &ip])
                .status()
                .is_ok_and(|s| s.success());
            let dom_ok = dns_ok
                && std::process::Command::new("resolvectl")
                    .args(["domain", iface_name, "~zw.internal"])
                    .status()
                    .is_ok_and(|s| s.success());
            if dom_ok {
                tracing::info!(
                    iface = iface_name,
                    listen = %listen_addr,
                    "split-dns: registered resolvectl route for ~zw.internal"
                );
            } else {
                tracing::info!(
                    listen = %listen_addr,
                    "split-dns: listening for *.zw.internal (resolvectl unavailable or unprivileged)"
                );
            }
            Self {
                macos_resolver_path: None,
                linux_iface_name: dom_ok.then(|| iface_name.to_string()),
            }
        }

        #[cfg(not(any(target_os = "macos", target_os = "linux")))]
        {
            let _ = iface_name;
            tracing::info!(listen = %listen_addr, "split-dns: listening for *.zw.internal");
            Self {
                macos_resolver_path: None,
                linux_iface_name: None,
            }
        }
    }
}

impl Drop for SplitDnsOsHook {
    fn drop(&mut self) {
        if let Some(ref path) = self.macos_resolver_path {
            if let Err(e) = remove_managed_file_if_owned(path) {
                tracing::warn!(path = %path.display(), error = %e, "split-dns: failed to clean resolver file");
            }
        }
        #[cfg(target_os = "linux")]
        if let Some(ref iface) = self.linux_iface_name {
            let _ = std::process::Command::new("resolvectl")
                .args(["revert", iface])
                .status();
        }
        #[cfg(not(target_os = "linux"))]
        let _ = &self.linux_iface_name;
    }
}

/// Owning handle for a running Split-DNS responder task and optional OS hook.
pub struct SplitDnsGuard {
    pub local_addr: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
    _os_hook: Option<SplitDnsOsHook>,
}

impl SplitDnsGuard {
    /// Stops the responder task and waits for exit.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for SplitDnsGuard {
    fn drop(&mut self) {
        if let Some(tx) = self.stop.take() {
            let _ = tx.send(());
        }
    }
}

/// Binds a UDP socket at `listen_addr` and spawns the Split-DNS responder task.
pub async fn spawn_split_dns(
    listen_addr: SocketAddr,
    table_rx: watch::Receiver<Arc<DnsTable>>,
    os_iface_name: Option<&str>,
) -> io::Result<SplitDnsGuard> {
    let socket = UdpSocket::bind(listen_addr).await?;
    let local_addr = socket.local_addr()?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let os_hook = os_iface_name.map(|iface| SplitDnsOsHook::register(iface, local_addr));

    let task = tokio::spawn(async move {
        let mut buf = [0u8; MAX_DNS_UDP_BUF];
        loop {
            let recv = tokio::select! {
                _ = &mut stop_rx => break,
                res = socket.recv_from(&mut buf) => res,
            };
            let (n, src) = match recv {
                Ok(pair) => pair,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionReset | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => {
                    tracing::warn!(error = %e, "split-dns recv_from failed; stopping responder");
                    break;
                }
            };
            let table = table_rx.borrow().clone();
            if let Some(resp) = handle_query(&buf[..n], &table) {
                let _ = socket.send_to(&resp, src).await;
            }
        }
    });

    Ok(SplitDnsGuard {
        local_addr,
        stop: Some(stop_tx),
        task: Some(task),
        _os_hook: os_hook,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn build_query(id: u16, name: &str, qtype: u16, qclass: u16) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&FLAG_RD.to_be_bytes()); // standard recursive query
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&[0u8; 6]); // AN/NS/AR=0
        for label in name.trim_end_matches('.').split('.') {
            if !label.is_empty() {
                pkt.push(label.len() as u8);
                pkt.extend_from_slice(label.as_bytes());
            }
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&qclass.to_be_bytes());
        pkt
    }

    fn parse_header(pkt: &[u8]) -> (u16, u16, u16, u16) {
        let id = u16::from_be_bytes([pkt[0], pkt[1]]);
        let flags = u16::from_be_bytes([pkt[2], pkt[3]]);
        let qd = u16::from_be_bytes([pkt[4], pkt[5]]);
        let an = u16::from_be_bytes([pkt[6], pkt[7]]);
        (id, flags, qd, an)
    }

    fn sample_table() -> DnsTable {
        let mut t = DnsTable::new();
        t.insert(
            "Laptop-01",
            Ipv4Addr::new(100, 64, 1, 10),
            "fd7a::10".parse().unwrap(),
        );
        t
    }

    #[test]
    fn a_and_aaaa_lookups_normalize_case_and_trailing_dot() {
        let table = sample_table();

        // A query with mixed case + trailing dot
        let q_a = build_query(0x1234, "LaPtOp-01.ZW.INTERNAL.", QTYPE_A, QCLASS_IN);
        let resp_a = handle_query(&q_a, &table).expect("valid A response");
        let (id, flags, qd, an) = parse_header(&resp_a);
        assert_eq!(id, 0x1234);
        assert_ne!(flags & FLAG_QR, 0);
        assert_ne!(flags & FLAG_AA, 0);
        assert_ne!(flags & FLAG_RD, 0);
        assert_eq!(flags & 0x000F, RCODE_NOERROR);
        assert_eq!((qd, an), (1, 1));
        assert_eq!(&resp_a[resp_a.len() - 4..], &[100, 64, 1, 10]);

        // AAAA query
        let q_aaaa = build_query(0x5678, "laptop-01.zw.internal", QTYPE_AAAA, QCLASS_IN);
        let resp_aaaa = handle_query(&q_aaaa, &table).expect("valid AAAA response");
        let (id, flags, qd, an) = parse_header(&resp_aaaa);
        assert_eq!(id, 0x5678);
        assert_eq!(flags & 0x000F, RCODE_NOERROR);
        assert_eq!((qd, an), (1, 1));
        let expected_v6: Ipv6Addr = "fd7a::10".parse().unwrap();
        assert_eq!(&resp_aaaa[resp_aaaa.len() - 16..], &expected_v6.octets());
    }

    #[test]
    fn nodata_for_mx_and_txt_on_known_host() {
        let table = sample_table();
        for qtype in [15u16, 16u16] {
            let q = build_query(0x0009, "laptop-01.zw.internal", qtype, QCLASS_IN);
            let resp = handle_query(&q, &table).expect("NODATA response");
            let (_, flags, qd, an) = parse_header(&resp);
            assert_eq!(flags & 0x000F, RCODE_NOERROR);
            assert_ne!(flags & FLAG_AA, 0);
            assert_eq!((qd, an), (1, 0));
        }
    }

    #[test]
    fn nxdomain_for_unknown_internal_and_zone_apex() {
        let table = sample_table();
        for name in ["missing.zw.internal", "zw.internal", "a.b.zw.internal"] {
            let q = build_query(0x000A, name, QTYPE_A, QCLASS_IN);
            let resp = handle_query(&q, &table).expect("NXDOMAIN response");
            let (_, flags, _, an) = parse_header(&resp);
            assert_eq!(
                flags & 0x000F,
                RCODE_NXDOMAIN,
                "expected NXDOMAIN for {name}"
            );
            assert_eq!(an, 0);
        }
    }

    #[test]
    fn refused_for_external_domains() {
        let table = sample_table();
        for name in ["example.com", "notzw.internal", "evil.zw.internal.com"] {
            let q = build_query(0x000B, name, QTYPE_A, QCLASS_IN);
            let resp = handle_query(&q, &table).expect("REFUSED response");
            let (_, flags, _, an) = parse_header(&resp);
            assert_eq!(flags & 0x000F, RCODE_REFUSED, "expected REFUSED for {name}");
            assert_eq!(flags & FLAG_AA, 0);
            assert_eq!(an, 0);
        }
    }

    #[test]
    fn malformed_packets_never_panic() {
        let table = sample_table();
        let bad_inputs: Vec<Vec<u8>> = vec![
            vec![],
            vec![0; 5],
            vec![0; 11],
            vec![0; 12], // QDCOUNT=0
            // Response packet (QR=1)
            vec![0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1],
            // Non-zero opcode
            vec![0, 1, 0x08, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1],
            // Truncated label length
            vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, b'a', b'b'],
            // Compression pointer in QNAME
            vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 1, 0, 1],
            // Label length > 63
            vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 64, b'a'],
            // Missing QTYPE/QCLASS
            vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, b'a', 0, 0, 1],
            // Oversized wire name (> 255 bytes)
            {
                let mut v = vec![0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
                for _ in 0..5 {
                    v.push(60);
                    v.extend(std::iter::repeat_n(b'a', 60));
                }
                v.extend_from_slice(&[0, 0, 1, 0, 1]);
                v
            },
        ];
        for bad in &bad_inputs {
            assert!(handle_query(bad, &table).is_none());
        }
    }

    #[tokio::test]
    async fn live_watch_table_update_reflects_added_and_removed_peers() {
        let (tx, rx) = watch::channel(Arc::new(DnsTable::new()));
        let guard = spawn_split_dns("127.0.0.1:0".parse().unwrap(), rx, None)
            .await
            .unwrap();
        let server_addr = guard.local_addr;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut buf = [0u8; 512];

        // Initially NXDOMAIN
        let q = build_query(1, "nas.zw.internal", QTYPE_A, QCLASS_IN);
        client.send_to(&q, server_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_header(&buf[..n]).1 & 0x000F, RCODE_NXDOMAIN);

        // Add peer dynamically
        let mut t = DnsTable::new();
        t.insert(
            "nas",
            Ipv4Addr::new(100, 64, 9, 9),
            "fd7a::9".parse().unwrap(),
        );
        tx.send(Arc::new(t)).unwrap();

        client.send_to(&q, server_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_header(&buf[..n]).1 & 0x000F, RCODE_NOERROR);
        assert_eq!(&buf[n - 4..n], &[100, 64, 9, 9]);

        // Remove peer
        tx.send(Arc::new(DnsTable::new())).unwrap();
        client.send_to(&q, server_addr).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), client.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(parse_header(&buf[..n]).1 & 0x000F, RCODE_NXDOMAIN);

        guard.shutdown().await;
    }

    #[test]
    fn managed_file_safety_refuses_to_delete_unmanaged_file() {
        let dir = std::env::temp_dir().join(format!("zeroweft-dns-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let unmanaged = dir.join("unmanaged");
        std::fs::write(&unmanaged, "nameserver 8.8.8.8\n").unwrap();
        assert!(!remove_managed_file_if_owned(&unmanaged).unwrap());
        assert!(unmanaged.exists());

        let managed = dir.join("managed");
        std::fs::write(
            &managed,
            format_macos_resolver("100.64.0.1:53".parse().unwrap()),
        )
        .unwrap();
        assert!(remove_managed_file_if_owned(&managed).unwrap());
        assert!(!managed.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_managed_resolver_refuses_symlinks_dangling_and_non_utf8_files() {
        let dir =
            std::env::temp_dir().join(format!("zeroweft-dns-write-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let new_content = format_macos_resolver("100.64.0.1:53".parse().unwrap());

        // Non-UTF-8 file must not be overwritten.
        let binary = dir.join("binary");
        std::fs::write(&binary, [0xFFu8, 0xFE, 0xFD]).unwrap();
        assert!(!write_managed_resolver_file(&binary, &new_content).unwrap());
        assert_eq!(std::fs::read(&binary).unwrap(), vec![0xFFu8, 0xFE, 0xFD]);

        // Non-managed UTF-8 file must not be overwritten.
        let unmanaged = dir.join("unmanaged");
        std::fs::write(&unmanaged, "nameserver 1.1.1.1\n").unwrap();
        assert!(!write_managed_resolver_file(&unmanaged, &new_content).unwrap());
        assert_eq!(
            std::fs::read_to_string(&unmanaged).unwrap(),
            "nameserver 1.1.1.1\n"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            // Live symlink must not be followed or overwritten.
            let target = dir.join("target");
            std::fs::write(
                &target,
                format!("{MANAGED_HEADER}\nnameserver 100.64.0.9\n"),
            )
            .unwrap();
            let link = dir.join("link");
            symlink(&target, &link).unwrap();
            assert!(!write_managed_resolver_file(&link, &new_content).unwrap());
            assert_eq!(
                std::fs::read_to_string(&target).unwrap(),
                format!("{MANAGED_HEADER}\nnameserver 100.64.0.9\n")
            );

            // Dangling symlink must not be followed or create the target.
            let missing_target = dir.join("missing");
            let dangling = dir.join("dangling");
            symlink(&missing_target, &dangling).unwrap();
            assert!(!write_managed_resolver_file(&dangling, &new_content).unwrap());
            assert!(!missing_target.exists());
        }

        // Fresh path succeeds, and updating a managed file succeeds.
        let fresh = dir.join("fresh");
        assert!(write_managed_resolver_file(&fresh, &new_content).unwrap());
        let updated = format_macos_resolver("100.64.0.2:5353".parse().unwrap());
        assert!(write_managed_resolver_file(&fresh, &updated).unwrap());
        assert_eq!(std::fs::read_to_string(&fresh).unwrap(), updated);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_qdcount_not_equal_to_one_and_refuses_non_in_qclass() {
        let table = sample_table();

        // QDCOUNT = 2 must be rejected cleanly.
        let mut q2 = build_query(0x0042, "laptop-01.zw.internal", QTYPE_A, QCLASS_IN);
        q2[4..6].copy_from_slice(&2u16.to_be_bytes());
        assert!(handle_query(&q2, &table).is_none());

        // Non-IN QCLASS (CH = 3) must return REFUSED even for a known host.
        let q_ch = build_query(0x0043, "laptop-01.zw.internal", QTYPE_A, 3);
        let resp = handle_query(&q_ch, &table).expect("REFUSED for non-IN class");
        let (_, flags, _, an) = parse_header(&resp);
        assert_eq!(flags & 0x000F, RCODE_REFUSED);
        assert_eq!(flags & FLAG_AA, 0);
        assert_eq!(an, 0);
    }
}
