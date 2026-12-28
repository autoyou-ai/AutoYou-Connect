// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Lightweight pure-Rust HTTP/1.1 + HTTPS + SSE client built on `hyper` and
//! `tokio-rustls` (`ring` + `webpki-roots`).
//!
//! Enforces HTTPS for remote origins (allowing loopback HTTP for local testing
//! and LAN Local Pair where explicitly requested), sends a proper AutoYou
//! `User-Agent` (avoiding Cloudflare 1010 blocks on `app.autoyou.me`), and
//! supports streaming Server-Sent Events (SSE) for Cloud Pair.

use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore};
use serde_json::Value;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

pub fn default_user_agent() -> String {
    let os = match std::env::consts::OS {
        "macos" => "macOS",
        "windows" => "Windows",
        "linux" => "Linux",
        other => other,
    };
    format!("AutoYou/{} ({os}; Rust)", env!("CARGO_PKG_VERSION"))
}

#[derive(Debug, Clone)]
pub struct ParsedUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
}

pub fn parse_url(raw: &str) -> Result<ParsedUrl, String> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| "invalid URL: missing scheme".to_string())?;
    let https = match scheme.to_ascii_lowercase().as_str() {
        "https" => true,
        "http" => false,
        other => return Err(format!("unsupported URL scheme: {other}")),
    };
    let (authority, path_part) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains(['@', '?', '#', '\\']) || authority.chars().any(char::is_whitespace) {
        return Err("Invalid server address.".into());
    }
    let default_port = if https { 443 } else { 80 };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, after) = stripped.split_once(']').ok_or_else(|| "invalid IPv6 host".to_string())?;
        if h.parse::<std::net::Ipv6Addr>().is_err() || (!after.is_empty() && !after.starts_with(':')) {
            return Err("Invalid IPv6 address.".into());
        }
        let p = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().map_err(|_| "invalid port".to_string())?,
            None => default_port,
        };
        (h.to_string(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().map_err(|_| "invalid port".to_string())?)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() || port == 0 {
        return Err("empty host in URL".into());
    }
    Ok(ParsedUrl { https, host, port, path_and_query: path_part.to_string() })
}

pub fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") || h.to_ascii_lowercase().ends_with(".localhost") {
        return true;
    }
    match h.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(IpAddr::V6(v6)) => v6.is_loopback(),
        Err(_) => false,
    }
}

pub fn is_loopback_or_private_host(host: &str) -> bool {
    if is_loopback_host(host) {
        return true;
    }
    let h = host.trim().trim_start_matches('[').trim_end_matches(']');
    match h.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.is_private() || v4.is_link_local(),
        Ok(IpAddr::V6(v6)) => (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80,
        Err(_) => false,
    }
}

pub fn is_loopback_or_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback() || v4.is_private() || v4.is_link_local())
                || (v6.segments()[0] & 0xfe00) == 0xfc00
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Never skip identity verification based on a private address. An operator can
/// restrict a private CA to exactly one service name, including a literal IP.
pub fn build_tls_config(host: &str) -> Result<Arc<ClientConfig>, String> {
    let builder = ClientConfig::builder_with_provider(autoyou_connect_tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {e}"))?;
    let mut roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    if std::env::var("AUTOYOU_CONNECT_CA_HOST").is_ok_and(|name| host.eq_ignore_ascii_case(&name)) {
        let error = "Check the private server certificate settings.";
        let path = std::path::PathBuf::from(std::env::var_os("AUTOYOU_CONNECT_CA_FILE").ok_or(error)?);
        if !path.is_absolute() || !path.metadata().is_ok_and(|m| m.is_file() && m.len() <= 65536) {
            return Err(error.into());
        }
        if let Some(root) = std::env::var_os("AUTOYOU_TEST_ROOT") {
            let root = std::fs::canonicalize(root).map_err(|_| error)?;
            if !path.canonicalize().map_err(|_| error)?.starts_with(root) {
                return Err(error.into());
            }
        }
        let ca = CertificateDer::from_pem_file(path).map_err(|_| error)?;
        roots = RootCertStore::empty();
        roots.add(ca).map_err(|_| error)?;
    }
    let mut cfg = builder.with_root_certificates(roots).with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

// Local Pair has its own authenticated exchange. Other HTTP callers must stay
// on loopback. Check the actual destination as well as the requested name.
fn check_destination(parsed: &ParsedUrl, peer: IpAddr, local_pair: bool) -> Result<(), String> {
    if is_loopback_host(&parsed.host) && !peer.is_loopback() {
        return Err("Local names must resolve to this computer.".into());
    }
    if parsed.https || (is_loopback_host(&parsed.host) && peer.is_loopback()) || (local_pair && is_loopback_or_private_ip(peer)) {
        return Ok(());
    }
    Err("Use an HTTPS address for a remote server.".into())
}

#[test]
fn restrict_cleartext_to_local_endpoints() {
    let lan = "192.168.1.2".parse().unwrap();
    let remote = "192.0.2.1".parse().unwrap();
    let same = parse_url("http://localhost").unwrap();
    let local = parse_url("http://192.168.1.2").unwrap();
    assert!(check_destination(&same, "127.0.0.1".parse().unwrap(), false).is_ok());
    assert!(check_destination(&same, lan, true).is_err());
    assert!(check_destination(&local, lan, false).is_err());
    assert!(check_destination(&local, lan, true).is_ok());
    assert!(check_destination(&local, remote, true).is_err());
    assert!(check_destination(&parse_url("https://example.org").unwrap(), remote, false).is_ok());
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: StatusCode,
    pub headers: http::HeaderMap,
    pub body: Bytes,
}

impl HttpResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }

    pub fn json(&self) -> Result<Value, String> {
        serde_json::from_slice(&self.body).map_err(|e| format!("invalid JSON response: {e}"))
    }
}

/// Decode a single form field. Form writers can send spaces as + or %20.
/// Preserve exact bytes so an invalid escape cannot turn into a password.
pub(crate) fn decode_form_value(input: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    let mut output = zeroize::Zeroizing::new(Vec::with_capacity(input.len()));
    let mut bytes = input.iter().copied();
    while let Some(byte) = bytes.next() {
        output.push(match byte {
            b'+' => b' ',
            b'%' => {
                let hi = char::from(bytes.next()?).to_digit(16)?;
                let lo = char::from(bytes.next()?).to_digit(16)?;
                (hi * 16 + lo) as u8
            }
            _ => byte,
        });
    }
    Some(output)
}

pub(crate) fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

/// Perform an HTTP/HTTPS request with optional headers, body, and timeout.
pub async fn http_request(
    method: Method,
    url: &str,
    headers: &[(&str, &str)],
    body: Bytes,
    timeout: Duration,
    local_pair: bool,
) -> Result<HttpResponse, String> {
    let parsed = parse_url(url)?;
    let addr = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let tcp = tokio::time::timeout(timeout.min(Duration::from_secs(15)), TcpStream::connect(&addr))
        .await
        .map_err(|_| format!("timed out connecting to {addr}"))?
        .map_err(|e| format!("could not connect to {addr}: {e}"))?;
    check_destination(&parsed, tcp.peer_addr().map_err(|e| e.to_string())?.ip(), local_pair)?;
    let _ = tcp.set_nodelay(true);

    let host_hdr = if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
        parsed.host.clone()
    } else if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };

    let mut req_builder = Request::builder()
        .method(method)
        .uri(&parsed.path_and_query)
        .header(header::HOST, host_hdr)
        .header(header::USER_AGENT, default_user_agent())
        .header(header::CONNECTION, "close");

    let mut has_content_len = false;
    for (k, v) in headers {
        if k.eq_ignore_ascii_case("content-length") {
            has_content_len = true;
        }
        req_builder = req_builder.header(*k, *v);
    }
    if !body.is_empty() && !has_content_len {
        req_builder = req_builder.header(header::CONTENT_LENGTH, body.len());
    }
    let req = req_builder.body(Full::new(body)).map_err(|e| format!("request build error: {e}"))?;

    if parsed.https {
        let tls_cfg = build_tls_config(&parsed.host)?;
        let sni = ServerName::try_from(parsed.host.clone()).map_err(|_| "invalid TLS server name".to_string())?;
        let tls = tokio::time::timeout(timeout.min(Duration::from_secs(15)), TlsConnector::from(tls_cfg).connect(sni, tcp))
            .await
            .map_err(|_| "TLS handshake timed out".to_string())?
            .map_err(|e| format!("TLS error: {e}"))?;
        send_http1(tls, req, timeout).await
    } else {
        send_http1(tcp, req, timeout).await
    }
}

async fn send_http1<S>(io: S, req: Request<Full<Bytes>>, timeout: Duration) -> Result<HttpResponse, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(io)).await.map_err(|e| format!("HTTP handshake error: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = tokio::time::timeout(timeout, sender.send_request(req))
        .await
        .map_err(|_| "HTTP request timed out".to_string())?
        .map_err(|e| format!("HTTP request error: {e}"))?;
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = tokio::time::timeout(timeout, http_body_util::Limited::new(resp.into_body(), 8 * 1024 * 1024).collect())
        .await
        .map_err(|_| "HTTP body timed out".to_string())?
        .map_err(|e| format!("HTTP body error: {e}"))?
        .to_bytes();
    Ok(HttpResponse { status, headers, body: bytes })
}

pub async fn http_json(
    method: Method,
    url: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&Value>,
    timeout: Duration,
    local_pair: bool,
) -> Result<(StatusCode, http::HeaderMap, Value), String> {
    let mut hdrs: Vec<(&str, &str)> = vec![("Accept", "application/json")];
    let payload = match body {
        Some(v) => {
            hdrs.push(("Content-Type", "application/json"));
            Bytes::from(serde_json::to_vec(v).map_err(|e| e.to_string())?)
        }
        None => Bytes::new(),
    };
    hdrs.extend_from_slice(extra_headers);
    let resp = http_request(method, url, &hdrs, payload, timeout, local_pair).await?;
    let val = serde_json::from_slice::<Value>(&resp.body)
        .unwrap_or_else(|_| serde_json::json!({"raw": String::from_utf8_lossy(&resp.body)}));
    Ok((resp.status, resp.headers, val))
}

#[derive(Debug, Clone)]
pub struct SseEvent {
    pub event: String,
    pub data: String,
    pub id: Option<String>,
}

/// Connect to an HTTP/HTTPS Server-Sent Events endpoint and stream parsed events.
/// Returns the HTTP response status + headers (useful for `Retry-After` on 429/503)
/// and an event receiver channel when status is 200 OK.
pub async fn open_sse_stream(
    url: &str,
    extra_headers: &[(&str, &str)],
    connect_timeout: Duration,
    local_pair: bool,
) -> Result<(StatusCode, http::HeaderMap, Option<mpsc::Receiver<SseEvent>>), String> {
    let parsed = parse_url(url)?;
    let addr = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let tcp = tokio::time::timeout(connect_timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| format!("timed out connecting to SSE {addr}"))?
        .map_err(|e| format!("SSE connect error: {e}"))?;
    check_destination(&parsed, tcp.peer_addr().map_err(|e| e.to_string())?.ip(), local_pair)?;
    let _ = tcp.set_nodelay(true);

    let host_hdr = if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
        parsed.host.clone()
    } else if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let mut req_builder = Request::builder()
        .method(Method::GET)
        .uri(&parsed.path_and_query)
        .header(header::HOST, host_hdr)
        .header(header::USER_AGENT, default_user_agent())
        .header(header::ACCEPT, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-cache");
    for (k, v) in extra_headers {
        req_builder = req_builder.header(*k, *v);
    }
    let req = req_builder.body(Full::new(Bytes::new())).map_err(|e| format!("SSE req error: {e}"))?;

    if parsed.https {
        let tls_cfg = build_tls_config(&parsed.host)?;
        let sni = ServerName::try_from(parsed.host.clone()).map_err(|_| "invalid TLS server name".to_string())?;
        let tls = tokio::time::timeout(connect_timeout, TlsConnector::from(tls_cfg).connect(sni, tcp))
            .await
            .map_err(|_| "SSE TLS handshake timed out".to_string())?
            .map_err(|e| format!("SSE TLS error: {e}"))?;
        drive_sse(tls, req, connect_timeout).await
    } else {
        drive_sse(tcp, req, connect_timeout).await
    }
}

async fn drive_sse<S>(
    io: S,
    req: Request<Full<Bytes>>,
    connect_timeout: Duration,
) -> Result<(StatusCode, http::HeaderMap, Option<mpsc::Receiver<SseEvent>>), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(io)).await.map_err(|e| format!("SSE handshake: {e}"))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = tokio::time::timeout(connect_timeout, sender.send_request(req))
        .await
        .map_err(|_| "SSE response timed out".to_string())?
        .map_err(|e| format!("SSE send_request: {e}"))?;
    let status = resp.status();
    let headers = resp.headers().clone();
    if status != StatusCode::OK {
        return Ok((status, headers, None));
    }

    let (tx, rx) = mpsc::channel::<SseEvent>(64);
    let mut body = resp.into_body();
    tokio::spawn(async move {
        let mut buf = String::new();
        let mut cur_event = String::new();
        let mut cur_data: Vec<String> = Vec::new();
        let mut cur_id: Option<String> = None;

        while let Some(frame_res) = body.frame().await {
            let Ok(frame) = frame_res else { break };
            let Some(data) = frame.data_ref() else { continue };
            let chunk = String::from_utf8_lossy(data);
            buf.push_str(&chunk);
            while let Some(nl) = buf.find('\n') {
                let mut line = buf[..nl].to_string();
                buf.drain(..=nl);
                if line.ends_with('\r') {
                    line.pop();
                }
                if line.is_empty() {
                    if !cur_data.is_empty() || !cur_event.is_empty() {
                        let ev = SseEvent {
                            event: if cur_event.is_empty() { "message".into() } else { std::mem::take(&mut cur_event) },
                            data: cur_data.join("\n"),
                            id: cur_id.take(),
                        };
                        cur_data.clear();
                        if tx.send(ev).await.is_err() {
                            return;
                        }
                    }
                    continue;
                }
                if line.starts_with(':') {
                    continue;
                }
                let (field, val) = match line.split_once(':') {
                    Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
                    None => (line.as_str(), ""),
                };
                match field {
                    "event" => cur_event = val.to_string(),
                    "data" => cur_data.push(val.to_string()),
                    "id" => cur_id = Some(val.to_string()),
                    _ => {}
                }
            }
        }
    });

    Ok((status, headers, Some(rx)))
}
