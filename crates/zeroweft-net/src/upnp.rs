//! Minimal zero-dependency best-effort UPnP IGD UDP port mapping helper.
//!
//! Strictly non-fatal: returns `None` on timeout or when no UPnP gateway responds.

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

/// Attempts to discover a UPnP IGD gateway, query its external IPv4 address,
/// and request a best-effort UDP port mapping for `port`.
pub async fn try_upnp_port_mapping(port: u16, timeout: Duration) -> Option<SocketAddr> {
    if port == 0 {
        return None;
    }
    tokio::time::timeout(timeout, discover_and_map(port))
        .await
        .ok()
        .flatten()
}

async fn discover_and_map(port: u16) -> Option<SocketAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let target: SocketAddr = SSDP_MULTICAST.parse().ok()?;
    sock.send_to(MSEARCH_REQ.as_bytes(), target).await.ok()?;

    let mut buf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).await.ok()?;
    let resp = std::str::from_utf8(&buf[..n]).ok()?;
    let location = extract_header(resp, "location")?;
    let (host, path) = parse_http_url(&location)?;

    let desc = http_request(&host, "GET", &path, None, "").await?;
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
    let ip_resp = http_request(
        &host,
        "POST",
        &ctrl_path,
        Some("urn:schemas-upnp-org:service:WANIPConnection:1#GetExternalIPAddress"),
        soap_ip,
    )
    .await?;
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
<NewInternalClient></NewInternalClient>\
<NewEnabled>1</NewEnabled>\
<NewPortMappingDescription>zeroweft</NewPortMappingDescription>\
<NewLeaseDuration>3600</NewLeaseDuration>\
</u:AddPortMapping></s:Body></s:Envelope>"
    );
    let _ = http_request(
        &host,
        "POST",
        &ctrl_path,
        Some("urn:schemas-upnp-org:service:WANIPConnection:1#AddPortMapping"),
        &soap_map,
    )
    .await;

    Some(SocketAddr::new(IpAddr::V4(ext_ip), port))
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

fn parse_http_url(url: &str) -> Option<(String, String)> {
    let rest = url.strip_prefix("http://")?;
    let (host, path) = rest.split_once('/')?;
    Some((host.to_string(), format!("/{path}")))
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
) -> Option<String> {
    let mut stream = TcpStream::connect(host).await.ok()?;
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
    String::from_utf8(resp).ok()
}
