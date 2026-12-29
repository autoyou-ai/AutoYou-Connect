// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A real local web app shared by a host and used by a peer.

use autoyou_connect_auth::store::StateDir;
use autoyou_connect_core::{ClientRegistry, Credentials, HostAuthority, JoinOutcome, Session, link::MemoryNetwork};
use autoyou_connect_http::{ServiceSpec, ServiceTable, answer_envelope, forward, request, serve_streams};
use autoyou_connect_wire::{MessageType, envelope::Envelope, identity::public_key};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

fn temp_dir(name: &str) -> PathBuf {
    static NEXT_ROOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT_ROOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join(format!("ayc-http-{name}-{}-{}-{sequence}", std::process::id(), autoyou_connect_wire::now_ms()))
}

/// The "already built" app: GET /hello and POST /echo.
async fn start_app() -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let service = service_fn(|request: hyper::Request<hyper::body::Incoming>| async move {
                    let path = request.uri().path().to_string();
                    let body = request.into_body().collect().await.unwrap().to_bytes();
                    let reply = match path.as_str() {
                        "/hello" => Bytes::from_static(b"hello from the shared app"),
                        "/echo" => body,
                        _ => Bytes::from_static(b"not found"),
                    };
                    Ok::<_, Infallible>(hyper::Response::new(Full::new(reply)))
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(socket), service).await;
            });
        }
    });
    address
}

async fn sessions() -> (Session, Session, Vec<PathBuf>) {
    sessions_with(None).await
}

async fn sessions_with(scopes: Option<&[&str]>) -> (Session, Session, Vec<PathBuf>) {
    let network = MemoryNetwork::new();
    let host_root = temp_dir("host");
    let client_root = temp_dir("client");
    let host_dir = StateDir::open(&host_root).unwrap();
    let host_id = public_key(&host_dir.identity().unwrap());
    let host = Arc::new(HostAuthority::open(host_dir, host_id, "App Host").unwrap());
    if let Some(scopes) = scopes {
        host.set_default_scopes(&scopes.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
    }
    let (acceptor, route) = network.listen(host_id);
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    tokio::spawn(host.clone().serve(Arc::new(acceptor), tx));
    let client_dir = StateDir::open(&client_root).unwrap();
    let client_id = public_key(&client_dir.identity().unwrap());
    let registry = ClientRegistry::open(client_dir, client_id).unwrap();
    let ticket = host.ticket(route, None).unwrap();
    let JoinOutcome::Session(peer, _) =
        registry.join(&network.connector(client_id), &ticket, &Credentials::none()).await.unwrap()
    else {
        panic!("expected session")
    };
    let host_session = tokio::time::timeout(Duration::from_secs(10), rx.recv()).await.unwrap().unwrap();
    (host_session, peer, vec![host_root, client_root])
}

async fn get(local: SocketAddr, method: &str, path: &str, body: Vec<u8>) -> (u16, Bytes) {
    let socket = tokio::net::TcpStream::connect(local).await.unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(socket)).await.unwrap();
    tokio::spawn(connection);
    let request = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", local.to_string())
        .body(Full::new(Bytes::from(body)))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let status = response.status().as_u16();
    (status, response.into_body().collect().await.unwrap().to_bytes())
}

#[tokio::test(flavor = "multi_thread")]
async fn chat_only_peer_cannot_open_a_registered_service_stream() {
    let (host, peer, roots) = sessions_with(Some(&["chat"])).await;
    let services = ServiceTable::new();
    services.insert(ServiceSpec::parse("web", &format!("http://{}", start_app().await)).unwrap());
    tokio::spawn(serve_streams(host, services));
    let denied = forward(peer.clone(), "web", "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (status, _) = get(denied.local_addr, "GET", "/hello", Vec::new()).await;
    assert_eq!(status, 502);
    assert!(!peer.is_closed());
    peer.close("done");
    for root in roots {
        let _ = std::fs::remove_dir_all(root);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_reaches_a_shared_local_app_three_ways() {
    let app = start_app().await;
    let (host_session, peer, roots) = sessions().await;
    let services = ServiceTable::new();
    services.insert(ServiceSpec::parse("web", &format!("http://{app}")).unwrap());
    tokio::spawn(serve_streams(host_session.clone(), services.clone()));

    // 1. A local forward, usable by any browser or tool on the peer machine.
    let local = forward(peer.clone(), "web", "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (status, body) = get(local.local_addr, "GET", "/hello", Vec::new()).await;
    assert_eq!(status, 200);
    assert_eq!(&body[..], b"hello from the shared app");
    let upload: Vec<u8> = (0..1_500_000).map(|i| (i % 253) as u8).collect();
    let (status, body) = get(local.local_addr, "POST", "/echo", upload.clone()).await;
    assert_eq!(status, 200);
    assert!(body[..] == upload[..], "echo mismatch");

    // 2. The in-process client.
    let response =
        request(&peer, "web", hyper::Request::get("/hello").header("host", "app").body(Full::new(Bytes::new())).unwrap())
            .await
            .unwrap();
    assert_eq!(response.body().as_ref(), b"hello from the shared app");

    // 3. The datachannel_manager envelope.
    let envelope = Envelope::new(
        MessageType::HttpRequest,
        serde_json::json!({"method": "POST", "url": "https://ignored.example/echo?x=1", "headers": {"Content-Type": "text/plain"}, "body": "ping"}),
    );
    let reply = answer_envelope(&services, &envelope).await.unwrap();
    assert_eq!(reply.message_type(), MessageType::HttpResponse);
    assert_eq!(reply.payload["status_code"], 200);
    assert_eq!(reply.payload["body"], "ping");
    assert_eq!(reply.payload["request_id"], envelope.header.message_id);

    // Unknown services are refused, never resolved from peer input.
    let missing = forward(peer.clone(), "not-shared", "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (status, _) = get(missing.local_addr, "GET", "/", Vec::new()).await;
    assert_eq!(status, 502);

    peer.close("done");
    for root in roots {
        let _ = std::fs::remove_dir_all(root);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn unavailable_app_responds_only_after_the_http_request_head() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (host_session, peer, roots) = sessions().await;
    tokio::spawn(serve_streams(host_session, ServiceTable::new()));
    let local = forward(peer.clone(), "not-shared", "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut socket = tokio::net::TcpStream::connect(local.local_addr).await.unwrap();
    let mut byte = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), socket.read(&mut byte)).await.is_err(),
        "an HTTP client must not receive an unsolicited response before sending its request"
    );
    socket.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n").await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_millis(100), socket.read(&mut byte)).await.is_err(),
        "wait for the complete request head, including fragmented headers"
    );
    socket.write_all(b"\r\n").await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), socket.read_to_end(&mut response)).await.unwrap().unwrap();
    let response = String::from_utf8(response).unwrap();
    assert!(response.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{response}");
    assert!(response.contains("isn't sharing this right now"), "{response}");
    peer.close("done");
    for root in roots {
        let _ = std::fs::remove_dir_all(root);
    }
}

#[test]
fn service_targets_parse_like_people_type_them() {
    let spec = ServiceSpec::parse("web", "3000").unwrap();
    assert_eq!(spec.address, "127.0.0.1:3000");
    let spec = ServiceSpec::parse("admin", "https://localhost:8443/dashboard").unwrap();
    assert_eq!(spec.address, "localhost:8443");
    assert_eq!(spec.server_name.as_deref(), Some("localhost"));
    let spec = ServiceSpec::parse("v6", "http://[::1]:8080").unwrap();
    assert_eq!(spec.address, "[::1]:8080");
    assert!(ServiceSpec::parse("db", "tcp://127.0.0.1").is_err());
    assert!(ServiceSpec::parse("bad name", "3000").is_err());
    assert!(ServiceSpec::parse("x", "ftp://host:21").is_err());
    let proxy = ServiceSpec::parse("web-proxy", "proxy").unwrap();
    assert_eq!(proxy.kind, autoyou_connect_http::ServiceKind::Proxy);
    assert!(!proxy.allow_private);
    assert!(ServiceSpec::parse("lan-proxy", "proxy://lan").unwrap().allow_private);
}

#[tokio::test(flavor = "multi_thread")]
async fn refused_service_waits_for_a_request_before_responding() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (host_session, peer, roots) = sessions().await;
    tokio::spawn(serve_streams(host_session, ServiceTable::new()));
    let local = forward(peer.clone(), "not-shared", "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut socket = tokio::net::TcpStream::connect(local.local_addr).await.unwrap();
    let mut byte = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(100), socket.read(&mut byte)).await.is_err(),
        "a TCP connection alone must not trigger an unsolicited HTTP response"
    );

    socket.write_all(b"GET / HTTP/1.1\r\nHost: app\r\nConnection: close\r\n\r\n").await.unwrap();
    socket.shutdown().await.unwrap();
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), socket.read_to_end(&mut reply)).await.unwrap().unwrap();
    let reply = String::from_utf8(reply).unwrap();
    assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
    let (_, body) = reply.split_once("\r\n\r\n").unwrap();
    assert_eq!(
        body,
        "AutoYou Connect: The other device isn't sharing this right now. Ask its owner to share it again, then reload this page.\n"
    );

    peer.close("done");
    for root in roots {
        let _ = std::fs::remove_dir_all(root);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_failure_hides_the_remote_address_and_os_error() {
    let (host_session, peer, roots) = sessions().await;
    tokio::spawn(async move {
        let incoming = host_session.accept_stream().await.unwrap();
        incoming.reject("upstream unreachable: 192.0.2.1:8080: Connection refused (os error 111)").await;
    });
    let local = forward(peer.clone(), "web", "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let (status, body) =
        tokio::time::timeout(Duration::from_secs(5), get(local.local_addr, "GET", "/", Vec::new())).await.unwrap();
    assert_eq!(status, 502);
    assert_eq!(
        &body[..],
        b"AutoYou Connect: The other device is connected, but this app isn't answering there. Check that it is running, then reload this page.\n"
    );

    peer.close("done");
    for root in roots {
        let _ = std::fs::remove_dir_all(root);
    }
}

async fn proxied(local: SocketAddr, request: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut socket = tokio::net::TcpStream::connect(local).await.unwrap();
    socket.write_all(request.as_bytes()).await.unwrap();
    let mut reply = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), socket.read_to_end(&mut reply)).await;
    String::from_utf8_lossy(&reply).into_owned()
}

fn absolute_get(app: SocketAddr) -> String {
    format!("GET http://{app}/hello HTTP/1.1\r\nHost: {app}\r\nConnection: close\r\n\r\n")
}

#[tokio::test(flavor = "multi_thread")]
async fn full_web_proxy_needs_its_scope_and_respects_the_lan_boundary() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let app = start_app().await;

    // A peer holding the proxy scope, with a LAN-enabled proxy: CONNECT and
    // absolute-form HTTP both reach the (loopback) app.
    let (host_session, peer, roots) = sessions_with(Some(&["browser", "chat", "proxy"])).await;
    let services = ServiceTable::new();
    services.insert(ServiceSpec::parse("lan-proxy", "proxy://lan").unwrap());
    services.insert(ServiceSpec::parse("web-proxy", "proxy").unwrap());
    tokio::spawn(serve_streams(host_session.clone(), services.clone()));
    let lan = forward(peer.clone(), "lan-proxy", "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let reply = proxied(lan.local_addr, &absolute_get(app)).await;
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(reply.ends_with("hello from the shared app"), "{reply}");

    let mut tunnel = tokio::net::TcpStream::connect(lan.local_addr).await.unwrap();
    tunnel.write_all(format!("CONNECT {app} HTTP/1.1\r\nHost: {app}\r\n\r\n").as_bytes()).await.unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0u8; 1];
        tokio::time::timeout(Duration::from_secs(10), tunnel.read_exact(&mut byte)).await.unwrap().unwrap();
        head.push(byte[0]);
    }
    assert!(head.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&head));
    tunnel.write_all(format!("GET /hello HTTP/1.1\r\nHost: {app}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut body = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), tunnel.read_to_end(&mut body)).await.unwrap().unwrap();
    assert!(String::from_utf8_lossy(&body).ends_with("hello from the shared app"));

    // The default proxy refuses the host's own loopback/LAN addresses.
    let public_only = forward(peer.clone(), "web-proxy", "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let reply = proxied(public_only.local_addr, &absolute_get(app)).await;
    assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
    assert!(reply.contains("not a public internet address"), "{reply}");
    peer.close("done");

    // A peer without the proxy scope cannot use it at all.
    let (host_session, peer, more_roots) = sessions().await;
    tokio::spawn(serve_streams(host_session, services));
    let denied = forward(peer.clone(), "lan-proxy", "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let reply = proxied(denied.local_addr, &absolute_get(app)).await;
    assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
    assert!(reply.contains("Internet permission"), "{reply}");
    peer.close("done");
    for root in roots.into_iter().chain(more_roots) {
        let _ = std::fs::remove_dir_all(root);
    }
}
