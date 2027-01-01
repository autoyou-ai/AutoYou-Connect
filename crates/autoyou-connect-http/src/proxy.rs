// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! "Full web" through a session: a standard HTTP proxy (CONNECT for HTTPS
//! and WebSockets over TLS, absolute-form requests for plain HTTP) served by
//! the host on a Connect stream. On the peer, [`crate::forward`] exposes it
//! as `127.0.0.1:<port>`; any existing browser or app configured with that
//! HTTP proxy then uses the host's internet connection, end to end encrypted
//! between the two devices.
//!
//! Zero trust: the peer needs the `proxy` scope, and destinations that
//! resolve to the host's loopback, private, link-local or otherwise
//! non-public addresses are refused unless the operator allowed the LAN.

use bytes::Bytes;
use http_body_util::{BodyExt, Empty, Full, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

type Body = BoxBody<Bytes, hyper::Error>;

fn text(status: StatusCode, message: &str) -> Response<Body> {
    let mut response =
        Response::new(Full::new(Bytes::from(format!("AutoYou Connect: {message}\n"))).map_err(|never| match never {}).boxed());
    *response.status_mut() = status;
    response
}

/// Is this address on the public internet?
pub fn is_public(ip: IpAddr) -> bool {
    internet_address(ip.to_canonical())
        && local_ip_address::list_afinet_netifas()
            .is_ok_and(|interfaces| !interfaces.iter().any(|(_, own)| own.to_canonical() == ip.to_canonical()))
}

fn internet_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || a == 0
                || (a == 100 && (64..128).contains(&b)) // carrier-grade NAT
                || (a == 198 && (b == 18 || b == 19)) // benchmarking
                || a >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // IPv4-compatible IPv6 (`::a.b.c.d`)
            if seg[..6] == [0; 6] && !v6.is_unspecified() && !v6.is_loopback() {
                let v4 = std::net::Ipv4Addr::new((seg[6] >> 8) as u8, seg[6] as u8, (seg[7] >> 8) as u8, seg[7] as u8);
                return is_public(IpAddr::V4(v4));
            }
            // IPv4-translated SIIT (`::ffff:0:0:0/96`, RFC 2765)
            if seg[..6] == [0, 0, 0, 0, 0xffff, 0] {
                let v4 = std::net::Ipv4Addr::new((seg[6] >> 8) as u8, seg[6] as u8, (seg[7] >> 8) as u8, seg[7] as u8);
                return is_public(IpAddr::V4(v4));
            }
            // NAT64 well-known (`64:ff9b::/96`) checks embedded IPv4; local-use (`64:ff9b:1::/48`, RFC 8215) is never public.
            if seg[0] == 0x0064 && seg[1] == 0xff9b {
                if seg[2..6] == [0; 4] {
                    let v4 = std::net::Ipv4Addr::new((seg[6] >> 8) as u8, seg[6] as u8, (seg[7] >> 8) as u8, seg[7] as u8);
                    return is_public(IpAddr::V4(v4));
                }
                return false;
            }
            // 6to4 (`2002::/16`) embeds IPv4 in segments[1..=2]
            if seg[0] == 0x2002 {
                let v4 = std::net::Ipv4Addr::new((seg[1] >> 8) as u8, seg[1] as u8, (seg[2] >> 8) as u8, seg[2] as u8);
                return is_public(IpAddr::V4(v4));
            }
            let first = seg[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (first & 0xfe00) == 0xfc00 // unique local
                || (first & 0xffc0) == 0xfe80 // link local
                || (first & 0xffc0) == 0xfec0 // deprecated site-local
                || (first == 0x0100 && seg[1..4] == [0; 3]) // RFC 6666 discard-only
                || (first == 0x2001 && seg[1] == 0x0000) // Teredo
                || (first == 0x2001 && seg[1] == 0x0db8)) // documentation
        }
    }
}

const NOT_A_PAGE: &str =
    "This isn't a web page. Enter this address in your browser's proxy setting to browse through the other device.";
const NO_REPLY: &str = "The website didn't finish answering. Reload this page to try again.";

/// The error is the sentence the browser shows; the log keeps the technical reason.
async fn connect(host: &str, port: u16, allow_private: bool) -> Result<TcpStream, String> {
    let not_found = || format!("The other device couldn't find {host}. Check the address, then try again.");
    let addresses: Vec<SocketAddr> = tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((host, port)))
        .await
        .map_err(|_| not_found())?
        .map_err(|error| {
            tracing::debug!(%error, "name lookup failed");
            not_found()
        })?
        .collect();
    let allowed: Vec<SocketAddr> = addresses.into_iter().filter(|a| allow_private || is_public(a.ip())).collect();
    if allowed.is_empty() {
        return Err(format!(
            "{host} is not a public internet address. To open it, ask the other device's owner to share their local network too."
        ));
    }
    let mut last = String::from("no address");
    for address in allowed {
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(address)).await {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(error)) => last = error.to_string(),
            Err(_) => last = "connect timed out".into(),
        }
    }
    tracing::debug!(error = %last, "website not reachable");
    Err(format!("The other device couldn't reach {host}. The website may be down. Try again later."))
}

fn authority(request: &Request<Incoming>) -> Option<(String, u16)> {
    let uri = request.uri();
    let host = uri.host()?.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("https") { 443 } else { 80 });
    Some((host, port))
}

async fn handle(request: Request<Incoming>, allow_private: bool) -> Result<Response<Body>, hyper::Error> {
    let Some((host, port)) = authority(&request) else {
        return Ok(text(StatusCode::BAD_REQUEST, NOT_A_PAGE));
    };
    if request.method() == Method::CONNECT {
        let upstream = match connect(&host, port, allow_private).await {
            Ok(upstream) => upstream,
            Err(error) => return Ok(text(StatusCode::BAD_GATEWAY, &error)),
        };
        tokio::spawn(async move {
            if let Ok(upgraded) = hyper::upgrade::on(request).await {
                let mut client = TokioIo::new(upgraded);
                let mut upstream = upstream;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
        });
        return Ok(Response::new(Empty::new().map_err(|never| match never {}).boxed()));
    }
    if request.uri().scheme_str() != Some("http") {
        return Ok(text(StatusCode::BAD_REQUEST, "Only addresses that start with http:// or https:// can open here."));
    }
    let upstream = match connect(&host, port, allow_private).await {
        Ok(upstream) => upstream,
        Err(error) => return Ok(text(StatusCode::BAD_GATEWAY, &error)),
    };
    let (mut sender, connection) = match hyper::client::conn::http1::handshake(TokioIo::new(upstream)).await {
        Ok(pair) => pair,
        Err(error) => {
            tracing::debug!(%error, "website connection failed");
            return Ok(text(StatusCode::BAD_GATEWAY, NO_REPLY));
        }
    };
    tokio::spawn(async move {
        let _ = connection.with_upgrades().await;
    });
    let (mut parts, body) = request.into_parts();
    let path = parts.uri.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
    parts.uri = path.parse().unwrap_or_default();
    let wants_upgrade = is_upgrade_request(&parts.headers);
    strip_hop_by_hop_headers(&mut parts.headers, wants_upgrade);
    let host_header = format_host_header(&host, port);
    if let Ok(value) = host_header.parse() {
        parts.headers.insert(hyper::header::HOST, value);
    }
    let mut out_req = Request::from_parts(parts, body);
    let client_upgrade = wants_upgrade.then(|| hyper::upgrade::on(&mut out_req));
    match sender.send_request(out_req).await {
        Ok(mut response) => {
            if response.status() == StatusCode::SWITCHING_PROTOCOLS
                && let Some(client_upgrade) = client_upgrade
            {
                let upstream_upgrade = hyper::upgrade::on(&mut response);
                tokio::spawn(async move {
                    if let (Ok(client), Ok(upstream)) = tokio::join!(client_upgrade, upstream_upgrade) {
                        let mut client_io = TokioIo::new(client);
                        let mut upstream_io = TokioIo::new(upstream);
                        let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_io).await;
                    }
                });
            }
            Ok(response.map(|body| body.boxed()))
        }
        Err(error) => {
            tracing::debug!(%error, "website did not answer");
            Ok(text(StatusCode::BAD_GATEWAY, NO_REPLY))
        }
    }
}

fn format_host_header(host: &str, port: u16) -> String {
    let formatted = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_string() };
    if port == 80 { formatted } else { format!("{formatted}:{port}") }
}

fn is_upgrade_request(headers: &hyper::HeaderMap) -> bool {
    let has_upgrade = headers.contains_key(hyper::header::UPGRADE);
    let conn_upgrade = headers
        .get_all(hyper::header::CONNECTION)
        .iter()
        .any(|val| val.to_str().ok().is_some_and(|s| s.split(',').any(|token| token.trim().eq_ignore_ascii_case("upgrade"))));
    has_upgrade && conn_upgrade
}

fn strip_hop_by_hop_headers(headers: &mut hyper::HeaderMap, preserve_upgrade: bool) {
    let mut extra: Vec<hyper::header::HeaderName> = Vec::new();
    for val in headers.get_all(hyper::header::CONNECTION) {
        if let Ok(text) = val.to_str() {
            for token in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                if preserve_upgrade && token.eq_ignore_ascii_case("upgrade") {
                    continue;
                }
                if let Ok(name) = hyper::header::HeaderName::from_bytes(token.as_bytes()) {
                    extra.push(name);
                }
            }
        }
    }
    for name in ["proxy-connection", "proxy-authorization", "proxy-authenticate", "keep-alive", "te", "trailer"] {
        headers.remove(name);
    }
    for name in extra {
        headers.remove(name);
    }
    if preserve_upgrade {
        headers.insert(hyper::header::CONNECTION, hyper::header::HeaderValue::from_static("upgrade"));
    } else {
        headers.remove(hyper::header::CONNECTION);
        headers.remove(hyper::header::UPGRADE);
    }
}

/// Serve the proxy protocol on one stream until the client closes it.
pub async fn serve<S>(stream: S, allow_private: bool)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |request| handle(request, allow_private));
    let _ = hyper::server::conn::http1::Builder::new()
        .preserve_header_case(true)
        .serve_connection(TokioIo::new(stream), service)
        .with_upgrades()
        .await;
}

#[cfg(test)]
mod tests {
    use super::{format_host_header, is_public, is_upgrade_request, strip_hop_by_hop_headers};

    #[test]
    fn ipv6_hosts_are_bracketed_in_host_header() {
        assert_eq!(format_host_header("example.com", 80), "example.com");
        assert_eq!(format_host_header("example.com", 8080), "example.com:8080");
        assert_eq!(format_host_header("2606:4700:4700::1111", 80), "[2606:4700:4700::1111]");
        assert_eq!(format_host_header("2606:4700:4700::1111", 8080), "[2606:4700:4700::1111]:8080");
        assert_eq!(format_host_header("[::1]", 8067), "[::1]:8067");
    }

    #[test]
    fn hop_by_hop_headers_strip_connection_tokens_and_preserve_websocket_upgrade() {
        let mut plain = hyper::HeaderMap::new();
        plain.insert("connection", "keep-alive, x-custom-hop".parse().unwrap());
        plain.insert("x-custom-hop", "drop-me".parse().unwrap());
        plain.insert("proxy-authorization", "Basic secret".parse().unwrap());
        plain.insert("x-keep", "ok".parse().unwrap());
        assert!(!is_upgrade_request(&plain));
        strip_hop_by_hop_headers(&mut plain, false);
        assert!(!plain.contains_key("connection"));
        assert!(!plain.contains_key("x-custom-hop"));
        assert!(!plain.contains_key("proxy-authorization"));
        assert_eq!(plain.get("x-keep").unwrap(), "ok");

        let mut ws = hyper::HeaderMap::new();
        ws.insert("connection", "Upgrade, x-temp".parse().unwrap());
        ws.insert("upgrade", "websocket".parse().unwrap());
        ws.insert("x-temp", "drop".parse().unwrap());
        assert!(is_upgrade_request(&ws));
        strip_hop_by_hop_headers(&mut ws, true);
        assert_eq!(ws.get("connection").unwrap(), "upgrade");
        assert_eq!(ws.get("upgrade").unwrap(), "websocket");
        assert!(!ws.contains_key("x-temp"));
    }

    #[test]
    fn only_public_destinations_are_allowed_by_default() {
        for public in ["1.1.1.1", "93.184.215.14", "2606:4700:4700::1111"] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
        for private in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::192.168.1.1",
            "64:ff9b:1::1.1.1.1",
            "::ffff:0:127.0.0.1",
            "fec0::1",
            "2002:7f00:0001::1",
            "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
            "100::1",
            "224.0.0.1",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private}");
        }
    }
}
