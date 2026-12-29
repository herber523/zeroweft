//! Zero-core-pollution localhost port / single-file sharing strictly bound
//! to the node's derived virtual mesh IP (never `0.0.0.0`).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Starts `zw share` strictly bound to `bind_ip` (derived mesh IPv4).
pub async fn run_share(
    target: String,
    bind_ip: Ipv4Addr,
    listen_port: u16,
    node_name: Option<String>,
) -> Result<(), String> {
    let bind_addr = SocketAddr::new(IpAddr::V4(bind_ip), listen_port);
    let listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|e| format!("failed to bind {bind_addr}: {e}"))?;
    let local = listener
        .local_addr()
        .map_err(|e| format!("failed to inspect local addr: {e}"))?;

    if let Some(port_str) = target.strip_prefix(':') {
        let backend_port: u16 = port_str
            .parse()
            .map_err(|_| format!("invalid backend port '{port_str}'"))?;
        let backend = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), backend_port);
        if let Some(ref name) = node_name {
            println!(
                "sharing http://{name}.zw.internal:{} -> {backend}",
                local.port()
            );
        }
        println!("sharing http://{local} -> {backend}");
        loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                res = listener.accept() => {
                    let (inbound, _) = res.map_err(|e| format!("accept failed: {e}"))?;
                    tokio::spawn(async move {
                        if let Ok(mut outbound) = TcpStream::connect(backend).await {
                            let mut inbound = inbound;
                            let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                        }
                    });
                }
            }
        }
        return Ok(());
    }

    let path = Path::new(&target);
    if !path.is_file() {
        return Err(format!(
            "share target '{}' is not a regular file",
            path.display()
        ));
    }
    let filename = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "share target has invalid UTF-8 filename".to_string())?
        .to_string();
    let body = Arc::new(
        std::fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?,
    );
    let expected_path = Arc::new(format!("/{filename}"));
    let filename_arc = Arc::new(filename.clone());

    if let Some(ref name) = node_name {
        println!(
            "sharing http://{name}.zw.internal:{}/{filename}",
            local.port()
        );
    }
    println!("sharing http://{local}/{filename}");

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            res = listener.accept() => {
                let (stream, _) = res.map_err(|e| format!("accept failed: {e}"))?;
                let body = body.clone();
                let expected = expected_path.clone();
                let fname = filename_arc.clone();
                tokio::spawn(async move {
                    let _ = serve_file_conn(stream, &expected, &fname, &body).await;
                });
            }
        }
    }
    Ok(())
}

/// Serves a single file over minimal HTTP/1.1, strictly rejecting path traversal (`..`).
pub async fn serve_file_conn(
    mut stream: TcpStream,
    expected_path: &str,
    filename: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let mut buf = [0u8; 2048];
    let n = stream.read(&mut buf).await?;
    if n == 0 {
        return Ok(());
    }
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("");

    if method != "GET" {
        return write_status(
            &mut stream,
            "405 Method Not Allowed",
            b"method not allowed\n",
        )
        .await;
    }
    let req_path = raw_path.split('?').next().unwrap_or(raw_path);
    if req_path.contains("..") || req_path.contains("%2e") || req_path.contains("%2E") {
        return write_status(&mut stream, "403 Forbidden", b"forbidden\n").await;
    }
    if req_path != expected_path {
        return write_status(&mut stream, "404 Not Found", b"not found\n").await;
    }

    let safe_name: String = filename
        .chars()
        .filter(|c| !matches!(c, '\r' | '\n' | '"' | '\\') && !c.is_control())
        .collect();
    let header = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Disposition: attachment; filename=\"{safe_name}\"\r\nContent-Type: application/octet-stream\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await
}

async fn write_status(stream: &mut TcpStream, status: &str, msg: &[u8]) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        msg.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.write_all(msg).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn fetch(addr: SocketAddr, path: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    }

    #[tokio::test]
    async fn file_share_serves_exact_bytes_and_rejects_traversal() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = b"hello-zeroweft-share-bytes".to_vec();

        let server = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                serve_file_conn(stream, "/hello.txt", "hello.txt", &payload)
                    .await
                    .unwrap();
            }
        });

        let ok = fetch(addr, "/hello.txt").await;
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(ok.contains("Content-Disposition: attachment; filename=\"hello.txt\""));
        assert!(ok.ends_with("hello-zeroweft-share-bytes"));

        let trav = fetch(addr, "/../etc/passwd").await;
        assert!(trav.starts_with("HTTP/1.1 403 Forbidden\r\n"));

        let miss = fetch(addr, "/other.txt").await;
        assert!(miss.starts_with("HTTP/1.1 404 Not Found\r\n"));

        server.await.unwrap();
    }

    #[tokio::test]
    async fn file_share_blocks_encoded_traversal_post_and_sanitizes_filename() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = b"ok".to_vec();

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (stream, _) = listener.accept().await.unwrap();
                serve_file_conn(
                    stream,
                    "/safe.txt",
                    "safe\r\nX-Injected: \"1\"\\x\x07.txt",
                    &payload,
                )
                .await
                .unwrap();
            }
        });

        let enc_lower = fetch(addr, "/%2e%2e/etc/passwd").await;
        assert!(enc_lower.starts_with("HTTP/1.1 403 Forbidden\r\n"));

        let enc_upper = fetch(addr, "/%2E%2E/secret").await;
        assert!(enc_upper.starts_with("HTTP/1.1 403 Forbidden\r\n"));

        let mut post = TcpStream::connect(addr).await.unwrap();
        post.write_all(b"POST /safe.txt HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut post_resp = String::new();
        post.read_to_string(&mut post_resp).await.unwrap();
        assert!(post_resp.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"));

        let ok = fetch(addr, "/safe.txt").await;
        assert!(ok.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(!ok.contains("\r\nX-Injected:"));
        assert!(ok.contains("filename=\"safeX-Injected: 1x.txt\""));

        server.await.unwrap();
    }
}
