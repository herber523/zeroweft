//! Minimal zero-dependency best-effort UPnP IGD UDP port mapping helper.
//!
//! Validates SSDP `LOCATION` URLs against the responder's LAN IPv4 address
//! to prevent LAN SSRF, verifies HTTP `200 OK` without SOAP faults, and supports
//! best-effort `DeletePortMapping` cleanup on shutdown.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Default timeout for the entire best-effort UPnP IGD discovery + mapping attempt.
pub const DEFAULT_UPNP_TIMEOUT: Duration = Duration::from_millis(1500);

const SSDP_MULTICAST: &str = "239.255.255.250:1900";
const MSEARCH_REQ: &str = "\
M-SEARCH * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 1\r\n\
ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";

/// Active best-effort UPnP IGD UDP port mapping lease.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpnpLease {
    pub external_addr: SocketAddr,
    pub gateway_host: String,
    pub control_path: String,
    pub internal_port: u16,
}

/// Validates an SSDP `LOCATION` URL against the SSDP responder's source IP.
///
/// Only accepts `http://<literal-private-ipv4>[:port]/<path>` where the host IP
/// matches `ssdp_src`, preventing LAN SSRF and DNS rebinding.
pub fn validate_ssdp_location(location: &str, ssdp_src: IpAddr) -> Option<(String, String)> {
    let rest = location.trim().strip_prefix("http://")?;
    let (authority, path_rest) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host_str, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().ok()?),
        None => (authority, 80u16),
    };
    let host_ip: Ipv4Addr = host_str.parse().ok()?;
    if IpAddr::V4(host_ip) != ssdp_src {
        return None;
    }
    if !host_ip.is_private()
        || host_ip.is_loopback()
        || host_ip.is_link_local()
        || host_ip.is_unspecified()
    {
        return None;
    }
    Some((format!("{host_ip}:{port}"), path_rest))
}

/// Returns `true` only when the HTTP response is `200 OK` with no SOAP/UPnP fault.
pub fn is_upnp_mapping_ok(http_resp: &str) -> bool {
    let Some(status_line) = http_resp.lines().next() else {
        return false;
    };
    let ok_status = status_line.starts_with("HTTP/1.") && status_line.contains(" 200 ");
    if !ok_status {
        return false;
    }
    let lower = http_resp.to_ascii_lowercase();
    !lower.contains(":fault") && !lower.contains("<fault") && !lower.contains("upnperror")
}

/// Read-only SSDP gateway discovery (used by `zw doctor` without creating a port mapping).
pub async fn discover_upnp_gateway(timeout: Duration) -> Option<String> {
    tokio::time::timeout(timeout, async {
        let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
        let target: SocketAddr = SSDP_MULTICAST.parse().ok()?;
        sock.send_to(MSEARCH_REQ.as_bytes(), target).await.ok()?;

        let mut buf = [0u8; 2048];
        let (n, ssdp_src) = sock.recv_from(&mut buf).await.ok()?;
        let resp = std::str::from_utf8(&buf[..n]).ok()?;
        let location = extract_header(resp, "location")?;
        let (gateway_host, _desc_path) = validate_ssdp_location(&location, ssdp_src.ip())?;
        Some(gateway_host)
    })
    .await
    .ok()
    .flatten()
}

/// Attempts to discover a UPnP IGD gateway, query its external IPv4 address,
/// and request a best-effort UDP port mapping for `port`.
pub async fn try_upnp_port_mapping(port: u16, timeout: Duration) -> Option<UpnpLease> {
    if port == 0 {
        return None;
    }
    tokio::time::timeout(timeout, discover_and_map(port))
        .await
        .ok()
        .flatten()
}

/// Best-effort `DeletePortMapping` cleanup called on clean tunnel shutdown.
pub async fn delete_port_mapping(lease: &UpnpLease, timeout: Duration) {
    let soap_del = format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:DeletePortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\
<NewRemoteHost></NewRemoteHost>\
<NewExternalPort>{}</NewExternalPort>\
<NewProtocol>UDP</NewProtocol>\
</u:DeletePortMapping></s:Body></s:Envelope>",
        lease.external_addr.port()
    );
    let _ = tokio::time::timeout(
        timeout,
        http_request(
            &lease.gateway_host,
            "POST",
            &lease.control_path,
            Some("urn:schemas-upnp-org:service:WANIPConnection:1#DeletePortMapping"),
            &soap_del,
        ),
    )
    .await;
}

async fn discover_and_map(port: u16) -> Option<UpnpLease> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let target: SocketAddr = SSDP_MULTICAST.parse().ok()?;
    sock.send_to(MSEARCH_REQ.as_bytes(), target).await.ok()?;

    let mut buf = [0u8; 2048];
    let (n, ssdp_src) = sock.recv_from(&mut buf).await.ok()?;
    let resp = std::str::from_utf8(&buf[..n]).ok()?;
    let location = extract_header(resp, "location")?;
    let (gateway_host, desc_path) = validate_ssdp_location(&location, ssdp_src.ip())?;

    let (desc, local_ip) = http_request(&gateway_host, "GET", &desc_path, None, "").await?;
    let IpAddr::V4(internal_client) = local_ip else {
        return None;
    };
    let control_path = extract_xml_tag(&desc, "controlURL")?;
    let ctrl_path = if control_path.starts_with('/') {
        control_path
    } else {
        format!("/{control_path}")
    };

    let soap_ip = "\
<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:GetExternalIPAddress xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\"/>\
</s:Body></s:Envelope>";
    let (ip_resp, _) = http_request(
        &gateway_host,
        "POST",
        &ctrl_path,
        Some("urn:schemas-upnp-org:service:WANIPConnection:1#GetExternalIPAddress"),
        soap_ip,
    )
    .await?;
    if !is_upnp_mapping_ok(&ip_resp) {
        return None;
    }
    let ext_ip: Ipv4Addr = extract_xml_tag(&ip_resp, "NewExternalIPAddress")?
        .trim()
        .parse()
        .ok()?;
    if ext_ip.is_unspecified() || ext_ip.is_private() || ext_ip.is_loopback() {
        return None;
    }

    let soap_map = format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" \
s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:WANIPConnection:1\">\
<NewRemoteHost></NewRemoteHost>\
<NewExternalPort>{port}</NewExternalPort>\
<NewProtocol>UDP</NewProtocol>\
<NewInternalPort>{port}</NewInternalPort>\
<NewInternalClient>{internal_client}</NewInternalClient>\
<NewEnabled>1</NewEnabled>\
<NewPortMappingDescription>zeroweft</NewPortMappingDescription>\
<NewLeaseDuration>3600</NewLeaseDuration>\
</u:AddPortMapping></s:Body></s:Envelope>"
    );
    let (map_resp, _) = http_request(
        &gateway_host,
        "POST",
        &ctrl_path,
        Some("urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping"),
        &soap_map,
    )
    .await?;
    if !is_upnp_mapping_ok(&map_resp) {
        return None;
    }

    Some(UpnpLease {
        external_addr: SocketAddr::new(IpAddr::V4(ext_ip), port),
        gateway_host,
        control_path: ctrl_path,
        internal_port: port,
    })
}

fn extract_header(resp: &str, name: &str) -> Option<String> {
    for line in resp.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim().to_string())
}

async fn http_request(
    host: &str,
    method: &str,
    path: &str,
    soap_action: Option<&str>,
    body: &str,
) -> Option<(String, IpAddr)> {
    let mut stream = TcpStream::connect(host).await.ok()?;
    let local_ip = stream.local_addr().ok()?.ip();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(action) = soap_action {
        req.push_str(&format!(
            "Content-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: \"{action}\"\r\n"
        ));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).await.ok()?;

    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp).await;
    Some((String::from_utf8(resp).ok()?, local_ip))
}
