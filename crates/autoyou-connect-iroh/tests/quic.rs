// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Two real Iroh endpoints on loopback (no relay, no discovery, no signaling
//! server): password pairing, reconnection, chat and a byte stream.

use autoyou_connect_core::{
    ClientRegistry, Credentials, HostAuthority, JoinOutcome, SessionEvent,
    auth::{SecurityMode, store::StateDir},
    wire::{Lane, auth::KdfParams, identity::public_key},
};
use autoyou_connect_iroh::{IrohConfig, IrohTransport, NetworkMode};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn temp_dir(name: &str) -> PathBuf {
    static NEXT_ROOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT_ROOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join(format!("ayc-iroh-{name}-{}-{}-{sequence}", std::process::id(), autoyou_connect_core::wire::now_ms()))
}

#[tokio::test(flavor = "multi_thread")]
async fn loopback_quic_pairing_session_and_stream() {
    let host_root = temp_dir("host");
    let client_root = temp_dir("client");
    let config = IrohConfig { mode: NetworkMode::Loopback, ..IrohConfig::default() };

    let host_dir = StateDir::open(&host_root).unwrap();
    let host_seed = host_dir.identity().unwrap();
    let host_transport = IrohTransport::bind(&host_seed, config.clone()).await.unwrap();
    assert_eq!(host_transport.local_id(), public_key(&host_seed));
    let authority = Arc::new(HostAuthority::open(host_dir, host_transport.local_id(), "Loopback Host").unwrap());
    authority
        .set_security(
            SecurityMode::Password,
            Some("synthetic loopback password"),
            false,
            KdfParams { m_kib: 8 * 1024, t: 1, p: 1 },
        )
        .unwrap();
    let (sessions_tx, mut sessions) = tokio::sync::mpsc::channel(8);
    tokio::spawn(authority.clone().serve(Arc::new(host_transport.acceptor()), sessions_tx));

    let client_dir = StateDir::open(&client_root).unwrap();
    let client_seed = client_dir.identity().unwrap();
    let client_transport = IrohTransport::bind(&client_seed, config).await.unwrap();
    let registry = ClientRegistry::open(client_dir, client_transport.local_id()).unwrap();
    let connector = client_transport.connector();

    let ticket = authority.ticket(host_transport.route(), None).unwrap();
    let text = ticket.encode().unwrap();
    let ticket = autoyou_connect_core::wire::ticket::ConnectTicket::decode(&text).unwrap();

    let outcome = tokio::time::timeout(
        Duration::from_secs(30),
        registry.join(&connector, &ticket, &Credentials::password("synthetic loopback password")),
    )
    .await
    .unwrap()
    .unwrap();
    let JoinOutcome::Session(session, summary) = outcome else { panic!("expected a session") };
    assert_eq!(summary.name.as_deref(), Some("Loopback Host"));
    assert_eq!(session.transport(), "iroh");
    let host_session = tokio::time::timeout(Duration::from_secs(10), sessions.recv()).await.unwrap().unwrap();
    // Hybrid post-quantum TLS 1.3 key exchange on both ends.
    assert_eq!(session.key_exchange(), Some("X25519MLKEM768"));
    assert_eq!(host_session.key_exchange(), Some("X25519MLKEM768"));

    session.chat("over quic").await.unwrap();
    loop {
        match tokio::time::timeout(Duration::from_secs(10), host_session.next_event()).await.unwrap().unwrap() {
            SessionEvent::Chat { text, .. } => {
                assert_eq!(text, "over quic");
                break;
            }
            SessionEvent::Closed(reason) => panic!("closed: {reason}"),
            _ => {}
        }
    }

    // A 2 MiB echo exercises reordering across one-frame-per-QUIC-stream.
    let echo_host = host_session.clone();
    tokio::spawn(async move {
        let incoming = echo_host.accept_stream().await.unwrap();
        let mut stream = incoming.accept(serde_json::json!({})).await.unwrap();
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.unwrap();
        stream.write_all(&all).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let mut stream = session.open_stream(Lane::Binary, serde_json::json!({"service": "echo"})).await.unwrap();
    let payload: Vec<u8> = (0..2 * 1024 * 1024).map(|i| (i * 7 % 256) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut back = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), stream.read_to_end(&mut back)).await.unwrap().unwrap();
    assert!(back == payload, "echo mismatch ({} bytes back)", back.len());

    // Reconnect by pinned key; the host remembers the device.
    session.close("bye");
    let host_id = ticket.endpoint_id().unwrap();
    let (again, _) =
        tokio::time::timeout(Duration::from_secs(30), registry.reconnect(&connector, &host_id, &Credentials::none()))
            .await
            .unwrap()
            .unwrap();
    assert!(again.generation() > session.generation());
    again.close("done");

    client_transport.close().await;
    host_transport.close().await;
    let _ = std::fs::remove_dir_all(host_root);
    let _ = std::fs::remove_dir_all(client_root);
}
