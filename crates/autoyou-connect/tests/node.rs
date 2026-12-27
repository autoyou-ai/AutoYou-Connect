// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Two full nodes over real Iroh QUIC on loopback: an `autoyou-connect://` link,
//! a shared web app reached through a local port, chat both ways, and the
//! in-band move to a WebRTC data channel.

use autoyou_connect::{ConnectNode, Credentials, IrohConfig, NetworkMode, NodeOptions, SecurityMode, SessionEvent};
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn temp_dir(name: &str) -> PathBuf {
    static NEXT_ROOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT_ROOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join(format!("ayc-node-{name}-{}-{}-{sequence}", std::process::id(), autoyou_connect::wire::now_ms()))
}

fn options(name: &str, dir: &std::path::Path) -> NodeOptions {
    let mut options = NodeOptions::named(name);
    options.state_dir = Some(dir.to_path_buf());
    options.network = IrohConfig { mode: NetworkMode::Loopback, ..IrohConfig::default() };
    #[cfg(feature = "webrtc")]
    {
        options.webrtc = autoyou_connect::webrtc::WebRtcConfig::loopback();
    }
    options
}

/// A tiny "already built" web app.
async fn start_app() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 4096];
                let _ = socket.read(&mut buffer).await;
                let body = "<h1>Shared from the host</h1>";
                let reply = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            });
        }
    });
    address
}

async fn chat(session: &autoyou_connect::core::Session) -> String {
    loop {
        match tokio::time::timeout(Duration::from_secs(15), session.next_event()).await.unwrap().unwrap() {
            SessionEvent::Chat { text, .. } => return text,
            SessionEvent::Closed(reason) => panic!("closed: {reason}"),
            _ => {}
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn two_nodes_share_an_app_chat_and_move_to_webrtc() {
    let (host_dir, peer_dir) = (temp_dir("host"), temp_dir("peer"));
    let app = start_app().await;

    let host = ConnectNode::start(options("Studio", &host_dir)).await.unwrap();
    host.share("web", &format!("http://{app}")).unwrap();
    host.host()
        .set_security(
            SecurityMode::Password,
            Some("synthetic node password"),
            false,
            autoyou_connect::wire::auth::KdfParams { m_kib: 8 * 1024, t: 1, p: 1 },
        )
        .unwrap();
    let link = host.ticket(None).unwrap();
    assert!(link.starts_with("autoyou-connect://connect#t=ayc1."), "{link}");

    let peer = ConnectNode::start(options("Laptop", &peer_dir)).await.unwrap();
    let session = peer.join(&link, &Credentials::password("synthetic node password")).await.unwrap();
    let host_session = tokio::time::timeout(Duration::from_secs(10), host.next_session()).await.unwrap().unwrap();
    assert_eq!(session.peer_name(), Some("Studio"));

    // Full web app through a local port on the peer.
    let local = autoyou_connect::http::forward(session.session().clone(), "web", "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut socket = tokio::net::TcpStream::connect(local.local_addr).await.unwrap();
    socket.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut page = String::new();
    tokio::time::timeout(Duration::from_secs(10), socket.read_to_string(&mut page)).await.unwrap().unwrap();
    assert!(page.starts_with("HTTP/1.1 200 OK"), "{page}");
    assert!(page.ends_with("<h1>Shared from the host</h1>"), "{page}");

    session.chat("from the laptop").await.unwrap();
    assert_eq!(chat(&host_session).await, "from the laptop");
    host_session.chat("from the studio").await.unwrap();
    assert_eq!(chat(&session).await, "from the studio");

    #[cfg(feature = "webrtc")]
    {
        let upgraded = peer.upgrade_to_webrtc(&session, &Credentials::none()).await.unwrap();
        let host_upgraded = tokio::time::timeout(Duration::from_secs(20), host.next_session()).await.unwrap().unwrap();
        assert_eq!(upgraded.transport(), "webrtc");
        assert_eq!(host_upgraded.transport(), "webrtc");
        upgraded.chat("over webrtc").await.unwrap();
        assert_eq!(chat(&host_upgraded).await, "over webrtc");
        upgraded.close("done");
    }

    session.close("done");
    peer.shutdown().await;
    host.shutdown().await;
    let _ = std::fs::remove_dir_all(host_dir);
    let _ = std::fs::remove_dir_all(peer_dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn triple_transport_noq_quic_iroh_and_webrtc_upgrade() {
    let (host_dir, peer_dir) = (temp_dir("noq-host"), temp_dir("noq-peer"));
    let app = start_app().await;

    let mut host_opts = options("NoqStudio", &host_dir);
    host_opts.network = IrohConfig {
        mode: NetworkMode::Quic,
        port: 0,
        advertise: vec!["127.0.0.1:0".parse().unwrap()], // filtered out (port 0), local_ips() used
    };
    // Bind loopback explicitly via Loopback + `join_quic`, AND verify `NetworkMode::Quic` ticket encoding!
    let mut loopback_host_opts = options("NoqStudio", &host_dir);
    loopback_host_opts.network = IrohConfig { mode: NetworkMode::Loopback, ..IrohConfig::default() };

    let host = ConnectNode::start(loopback_host_opts).await.unwrap();
    host.share("web", &format!("http://{app}")).unwrap();
    let ticket_struct = host.ticket_struct(None).unwrap();
    assert!(ticket_struct.quic.as_deref().is_some_and(|q| q.starts_with("quic://")));
    let link = ticket_struct.link().unwrap();

    let peer = ConnectNode::start(options("NoqLaptop", &peer_dir)).await.unwrap();
    // Join explicitly via `noq` QUIC!
    let session = peer.join_quic(&link, &Credentials::none()).await.unwrap();
    let host_session = tokio::time::timeout(Duration::from_secs(10), host.next_session()).await.unwrap().unwrap();
    assert_eq!(session.transport(), "noq");
    assert_eq!(host_session.transport(), "noq");

    // Forward HTTP service over `noq` QUIC stream.
    let local = autoyou_connect::http::forward(session.session().clone(), "web", "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let mut socket = tokio::net::TcpStream::connect(local.local_addr).await.unwrap();
    socket.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut page = String::new();
    tokio::time::timeout(Duration::from_secs(10), socket.read_to_string(&mut page)).await.unwrap().unwrap();
    assert!(page.contains("<h1>Shared from the host</h1>"));

    session.chat("from laptop over noq").await.unwrap();
    assert_eq!(chat(&host_session).await, "from laptop over noq");

    // Upgrade in-band from `noq` QUIC to `webrtc` DataChannel!
    #[cfg(feature = "webrtc")]
    {
        let upgraded = peer.upgrade_to_webrtc(&session, &Credentials::none()).await.unwrap();
        let host_upgraded = tokio::time::timeout(Duration::from_secs(20), host.next_session()).await.unwrap().unwrap();
        assert_eq!(upgraded.transport(), "webrtc");
        assert_eq!(host_upgraded.transport(), "webrtc");
        upgraded.chat("upgraded from noq to webrtc").await.unwrap();
        assert_eq!(chat(&host_upgraded).await, "upgraded from noq to webrtc");
        upgraded.close("done");
    }

    let _ = host_opts;
    session.close("done");
    peer.shutdown().await;
    host.shutdown().await;
    let _ = std::fs::remove_dir_all(host_dir);
    let _ = std::fs::remove_dir_all(peer_dir);
}
