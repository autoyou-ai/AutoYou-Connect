// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Integration tests for direct `noq` QUIC transport (`autoyou-connect-quic`):
//! 1. Full enrollment (`autoyou/pair/1` + `SessionContinue`), reconnect
//!    (`autoyou/session/1`), bidirectional chat, and 3 MiB flow-controlled
//!    stream transfer over raw `noq` QUIC with TLS 1.3 Ed25519 raw public keys.
//! 2. Pinning defense: dialing an address whose actual Ed25519 key differs from
//!    the expected endpoint ID fails closed during the TLS 1.3 handshake.
//! 3. Untrusted frame defense (`host_untrusted_frames` parity with
//!    `codex/iroh-transport-parity`): pre-admission Control frames, `u32::MAX`
//!    oversized headers, and hidden trailing bytes after a frame all fail closed
//!    without reaching application dispatch.

use autoyou_connect_auth::store::StateDir;
use autoyou_connect_core::{ClientRegistry, Credentials, HostAuthority, JoinOutcome, LinkConnector, SessionEvent};
use autoyou_connect_quic::{NoqTransport, QuicConfig, format_quic_route};
use autoyou_connect_wire::{
    FrameHeader, Lane, PAIR_ALPN, SESSION_ALPN, endpoint_string,
    ticket::{ConnectTicket, SecurityMode},
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn temp_dir(label: &str) -> PathBuf {
    static NEXT_ROOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT_ROOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("ayc-noq-{label}-{}-{}-{sequence}", std::process::id(), autoyou_connect_wire::now_ms()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test(flavor = "multi_thread")]
async fn loopback_noq_quic_pairing_reconnect_chat_and_large_stream() {
    let (host_dir, client_dir) = (temp_dir("host"), temp_dir("client"));
    let host_state = StateDir::open(&host_dir).unwrap();
    let client_state = StateDir::open(&client_dir).unwrap();
    let host_seed = host_state.identity().unwrap();
    let client_seed = client_state.identity().unwrap();

    let host_tp = NoqTransport::bind(&host_seed, QuicConfig::loopback()).unwrap();
    let client_tp = NoqTransport::bind(&client_seed, QuicConfig::loopback()).unwrap();
    let host_route = host_tp.route().unwrap();

    let host_auth = Arc::new(HostAuthority::open(host_state, host_tp.local_id(), "Noq Studio").unwrap());
    host_auth.set_route(host_route.clone());
    let client_reg = Arc::new(ClientRegistry::open(client_state, client_tp.local_id()).unwrap());

    let (incoming_tx, mut incoming_rx) = tokio::sync::mpsc::channel(8);
    let acceptor = Arc::new(host_tp.acceptor());
    let serve_auth = host_auth.clone();
    tokio::spawn(async move { serve_auth.serve(acceptor, incoming_tx).await });

    // 1. Pair + continue into session over raw `noq` QUIC.
    let secret = [0x33u8; 32];
    host_auth
        .set_security(
            SecurityMode::Password,
            Some("synthetic-noq-password"),
            false,
            autoyou_connect_wire::auth::KdfParams { m_kib: 8 * 1024, t: 1, p: 1 },
        )
        .unwrap();
    let reusable = host_auth.snapshot().link.unwrap().bytes().unwrap();
    let _ = secret;
    let connector = client_tp.connector();
    let pair_link = connector.connect(&host_route, PAIR_ALPN).await.unwrap();
    let (client_session, summary) = client_reg
        .admit_link(pair_link, Some(reusable), &host_route, &Credentials::password("synthetic-noq-password"))
        .await
        .unwrap();
    assert_eq!(summary.name.as_deref(), Some("Noq Studio"));
    assert_eq!(client_session.transport(), "noq");

    let host_session = tokio::time::timeout(Duration::from_secs(10), incoming_rx.recv()).await.unwrap().unwrap();
    assert_eq!(host_session.transport(), "noq");
    // Hybrid post-quantum TLS 1.3 key exchange on both ends.
    assert_eq!(client_session.key_exchange(), Some("X25519MLKEM768"));
    assert_eq!(host_session.key_exchange(), Some("X25519MLKEM768"));

    // 2. Bidirectional chat + 3 MiB stream (exceeds 2 MiB window, exercising Credit flow control).
    client_session.chat("hello over raw noq").await.unwrap();
    match tokio::time::timeout(Duration::from_secs(5), host_session.next_event()).await.unwrap().unwrap() {
        SessionEvent::Chat { text, .. } => assert_eq!(text, "hello over raw noq"),
        other => panic!("unexpected event: {other:?}"),
    }

    let echo_host = host_session.clone();
    tokio::spawn(async move {
        let incoming = echo_host.accept_stream().await.unwrap();
        let mut s = incoming.accept(serde_json::json!({"ok": true})).await.unwrap();
        let mut data = Vec::new();
        s.read_to_end(&mut data).await.unwrap();
        s.write_all(&data).await.unwrap();
        s.shutdown().await.unwrap();
    });

    let payload: Vec<u8> = (0..(3 * 1024 * 1024)).map(|i| (i * 29 + 7) as u8).collect();
    let mut stream = client_session.open_stream(Lane::Binary, serde_json::json!({"kind": "echo"})).await.unwrap();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut echoed = Vec::new();
    stream.read_to_end(&mut echoed).await.unwrap();
    assert_eq!(echoed.len(), payload.len());
    assert_eq!(echoed, payload);

    // 3. Close and reconnect on `SESSION_ALPN` with pinned key + generation floor!
    client_session.close("reconnect check");
    let (reconnected, _) = client_reg.reconnect(&connector, &summary.endpoint_id, &Credentials::none()).await.unwrap();
    let host_reconnected = tokio::time::timeout(Duration::from_secs(10), incoming_rx.recv()).await.unwrap().unwrap();
    assert_eq!(reconnected.generation(), 3);
    assert_eq!(host_reconnected.generation(), 3);
    assert_eq!(reconnected.key_exchange(), Some("X25519MLKEM768"));

    // 4. Key-pinning check: dialing host's UDP port while expecting a different Ed25519 key fails TLS handshake!
    let wrong_id = endpoint_string(&autoyou_connect_wire::identity::public_key(&[0x99u8; 32])).unwrap();
    let forged_route = format_quic_route(&wrong_id, &host_tp.candidate_addrs());
    assert!(connector.connect(&forged_route, SESSION_ALPN).await.is_err());

    let _ = ConnectTicket::new;
    let _ = JoinOutcome::Paired;
    reconnected.close("done");
    client_tp.close().await;
    host_tp.close().await;
    let _ = std::fs::remove_dir_all(host_dir);
    let _ = std::fs::remove_dir_all(client_dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn raw_unadmitted_oversized_and_trailing_frames_fail_closed_on_noq() {
    for kind in 0..3 {
        let (host_dir, attacker_dir) = (temp_dir("guard-host"), temp_dir("guard-attacker"));
        let host_state = StateDir::open(&host_dir).unwrap();
        let attacker_state = StateDir::open(&attacker_dir).unwrap();
        let host_seed = host_state.identity().unwrap();
        let attacker_seed = attacker_state.identity().unwrap();

        let host_tp = NoqTransport::bind(&host_seed, QuicConfig::loopback()).unwrap();
        let attacker_tp = NoqTransport::bind(&attacker_seed, QuicConfig::loopback()).unwrap();
        let route = host_tp.route().unwrap();

        let host_auth = Arc::new(HostAuthority::open(host_state, host_tp.local_id(), "Guarded").unwrap());
        let (incoming_tx, mut incoming_rx) = tokio::sync::mpsc::channel(4);
        let acceptor = Arc::new(host_tp.acceptor());
        let serve_auth = host_auth.clone();
        tokio::spawn(async move { serve_auth.serve(acceptor, incoming_tx).await });

        // Open a real `noq::Connection` and inject hostile wire bytes directly on a uni-stream!
        let conn = attacker_tp.connector().connect_raw(&route, PAIR_ALPN).await.unwrap();
        let mut send = conn.open_uni().await.unwrap();
        let mut header = FrameHeader {
            lane: if kind == 0 { Lane::Control } else { Lane::Enrollment },
            generation: 0,
            stream_id: 0,
            sequence: 0,
            length: 0,
        }
        .encode()
        .unwrap();
        if kind == 1 {
            // Claim `u32::MAX` payload length — must be rejected BEFORE allocation!
            header[32..36].copy_from_slice(&u32::MAX.to_be_bytes());
        }
        send.write_all(&header).await.unwrap();
        if kind == 2 {
            // Inject hidden trailing bytes after a 0-length frame!
            send.write_all(b"unexpected trailing bytes").await.unwrap();
        }
        send.finish().unwrap();

        tokio::time::timeout(Duration::from_secs(5), conn.closed()).await.unwrap();
        assert!(incoming_rx.try_recv().is_err(), "hostile wire frame must never admit a Session");

        attacker_tp.close().await;
        host_tp.close().await;
        let _ = std::fs::remove_dir_all(host_dir);
        let _ = std::fs::remove_dir_all(attacker_dir);
    }
}
