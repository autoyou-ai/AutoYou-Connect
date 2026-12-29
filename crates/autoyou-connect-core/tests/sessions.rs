// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end enrollment and session behaviour over the in-memory network.
//! All state lives under a per-test temporary directory (or AUTOYOU_TEST_ROOT).

use autoyou_connect_core::{
    ClientRegistry, ConnectError, Credentials, HostAuthority, JoinOutcome, Session, SessionEvent,
    auth::{
        SecurityMode,
        store::StateDir,
        totp::{TotpSecret, unix_seconds},
    },
    link::MemoryNetwork,
    wire::{
        Lane,
        auth::KdfParams,
        call::{CallEvent, CallState},
        identity::public_key,
        media::{Codec, MediaFrame, MediaHeader, MediaKind},
    },
};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const FAST_KDF: KdfParams = KdfParams { m_kib: 8 * 1024, t: 1, p: 1 };

fn temp_dir(name: &str) -> PathBuf {
    static NEXT_ROOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT_ROOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let unique = format!("ayc-core-{name}-{}-{}-{sequence}", std::process::id(), autoyou_connect_core::wire::now_ms());
    base.join(unique)
}

struct World {
    network: Arc<MemoryNetwork>,
    host: Arc<HostAuthority>,
    route: String,
    sessions: tokio::sync::mpsc::Receiver<Session>,
    roots: Vec<PathBuf>,
}

impl Drop for World {
    fn drop(&mut self) {
        for root in &self.roots {
            let _ = std::fs::remove_dir_all(root);
        }
    }
}

fn world(name: &str) -> World {
    let network = MemoryNetwork::new();
    let root = temp_dir(&format!("{name}-host"));
    let dir = StateDir::open(&root).unwrap();
    let seed = dir.identity().unwrap();
    let id = public_key(&seed);
    let host = Arc::new(HostAuthority::open(dir, id, "Synthetic Host").unwrap());
    let (acceptor, route) = network.listen(id);
    let (tx, sessions) = tokio::sync::mpsc::channel(16);
    tokio::spawn(host.clone().serve(Arc::new(acceptor), tx));
    World { network, host, route, sessions, roots: vec![root] }
}

fn client(world: &mut World, name: &str) -> (ClientRegistry, autoyou_connect_core::link::MemoryConnector) {
    let root = temp_dir(&format!("{name}-client"));
    let dir = StateDir::open(&root).unwrap();
    let id = public_key(&dir.identity().unwrap());
    world.roots.push(root);
    (ClientRegistry::open(dir, id).unwrap(), world.network.connector(id))
}

async fn host_session(world: &mut World) -> Session {
    tokio::time::timeout(Duration::from_secs(10), world.sessions.recv()).await.unwrap().unwrap()
}

async fn next_chat(session: &Session) -> String {
    loop {
        match tokio::time::timeout(Duration::from_secs(10), session.next_event()).await.unwrap().unwrap() {
            SessionEvent::Chat { text, .. } => return text,
            SessionEvent::Closed(reason) => panic!("closed: {reason}"),
            _ => continue,
        }
    }
}

fn joined(outcome: JoinOutcome) -> Session {
    match outcome {
        JoinOutcome::Session(session, summary) => {
            assert_eq!(summary.name.as_deref(), Some("Synthetic Host"));
            session
        }
        JoinOutcome::Paired(_) => panic!("Connect hosts continue the session on the pairing link"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn invite_pairs_once_then_reconnects_by_key() {
    let mut world = world("invite");
    let (registry, connector) = client(&mut world, "invite");
    let ticket = world.host.ticket(world.route.clone(), None).unwrap();
    assert_eq!(ticket.security, SecurityMode::Invite);

    let session = joined(registry.join(&connector, &ticket, &Credentials::none()).await.unwrap());
    let host_side = host_session(&mut world).await;
    assert_eq!(session.generation(), 2, "pairing used generation 1, the session generation 2");
    assert_eq!(host_side.generation(), 2);

    session.chat("hello host").await.unwrap();
    assert_eq!(next_chat(&host_side).await, "hello host");
    host_side.chat("hello peer").await.unwrap();
    assert_eq!(next_chat(&session).await, "hello peer");
    session.close("done");

    // The single-use invitation cannot be redeemed twice.
    let (other, other_connector) = client(&mut world, "invite-second");
    let error = other.join(&other_connector, &ticket, &Credentials::none()).await.err().unwrap();
    assert!(matches!(error, ConnectError::Denied(_)), "{error:?}");

    // The paired device reconnects with its pinned key and a newer generation.
    let host_id = ticket.endpoint_id().unwrap();
    let (again, summary) = registry.reconnect(&connector, &host_id, &Credentials::none()).await.unwrap();
    assert_eq!(summary.endpoint_id, host_id);
    assert_eq!(again.generation(), 3);
    let host_again = host_session(&mut world).await;
    again.chat("back").await.unwrap();
    assert_eq!(next_chat(&host_again).await, "back");
}

#[tokio::test]
async fn a_reply_in_flight_cannot_restore_a_forgotten_host() {
    let mut world = world("forget");
    let (registry, connector) = client(&mut world, "forget");
    let ticket = world.host.ticket(world.route.clone(), None).unwrap();
    let credentials = Credentials::none();
    let session = joined(registry.join(&connector, &ticket, &credentials).await.unwrap());
    let _first_host_session = host_session(&mut world).await;
    session.close("done");
    let host_id = ticket.endpoint_id().unwrap();

    // On the single-thread executor the host cannot answer during this first poll.
    let retry = registry.reconnect(&connector, &host_id, &credentials);
    tokio::pin!(retry);
    tokio::select! {
        biased;
        _ = &mut retry => panic!("the host has not answered yet"),
        _ = std::future::ready(()) => {}
    }
    assert!(registry.forget(&host_id).unwrap());
    assert!(matches!(retry.await, Err(ConnectError::NeedsPairing)));
    assert!(registry.hosts().is_empty());
    assert!(StateDir::open(&world.roots[1]).unwrap().load_client().unwrap().hosts.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn password_and_authenticator_mode_enforces_both_factors() {
    let mut world = world("totp");
    let secret: TotpSecret =
        world.host.set_security(SecurityMode::PasswordTotp, Some("synthetic share password"), false, FAST_KDF).unwrap().unwrap();
    let ticket = world.host.ticket(world.route.clone(), None).unwrap();
    assert_eq!(ticket.security, SecurityMode::PasswordTotp);

    let (registry, connector) = client(&mut world, "totp");
    let missing = registry.join(&connector, &ticket, &Credentials::none()).await.err().unwrap();
    assert_eq!(missing, ConnectError::PasswordRequired);
    let no_code = registry.join(&connector, &ticket, &Credentials::password("synthetic share password")).await.err().unwrap();
    assert_eq!(no_code, ConnectError::TotpRequired);
    let wrong = registry
        .join(&connector, &ticket, &Credentials::password("synthetic wrong password").with_totp(&secret.code_at(unix_seconds())))
        .await
        .err()
        .unwrap();
    assert!(matches!(wrong, ConnectError::Denied(_)), "{wrong:?}");

    let code = secret.code_at(unix_seconds());
    let session = joined(
        registry.join(&connector, &ticket, &Credentials::password("synthetic share password").with_totp(&code)).await.unwrap(),
    );
    let host_side = host_session(&mut world).await;
    session.chat("two factors").await.unwrap();
    assert_eq!(next_chat(&host_side).await, "two factors");

    // The same code cannot be replayed by another device.
    let (other, other_connector) = client(&mut world, "totp-replay");
    let replay = other
        .join(&other_connector, &ticket, &Credentials::password("synthetic share password").with_totp(&code))
        .await
        .err()
        .unwrap();
    assert!(matches!(replay, ConnectError::Denied(_) | ConnectError::RateLimited(_)), "{replay:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn link_mode_is_reusable_and_rotation_revokes_it() {
    let mut world = world("link");
    world.host.set_security(SecurityMode::Link, None, false, FAST_KDF).unwrap();
    let ticket = world.host.ticket(world.route.clone(), None).unwrap();
    for name in ["link-a", "link-b"] {
        let (registry, connector) = client(&mut world, name);
        joined(registry.join(&connector, &ticket, &Credentials::none()).await.unwrap());
        host_session(&mut world).await;
    }
    world.host.rotate_link(None).unwrap();
    let (registry, connector) = client(&mut world, "link-c");
    assert!(registry.join(&connector, &ticket, &Credentials::none()).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn choosing_single_use_invites_stops_an_old_shareable_link() {
    let mut world = world("link-off");
    world.host.set_security(SecurityMode::Link, None, false, FAST_KDF).unwrap();
    let old = world.host.ticket(world.route.clone(), None).unwrap();
    // A saved state from an earlier version can still hold the reusable link in this mode.
    let link = world.host.snapshot().link;
    world.host.set_security(SecurityMode::Invite, None, false, FAST_KDF).unwrap();
    assert!(world.host.snapshot().link.is_none());
    world
        .host
        .update(|state| {
            state.link = link;
            Ok(())
        })
        .unwrap();
    let (registry, connector) = client(&mut world, "link-off-a");
    assert!(registry.join(&connector, &old, &Credentials::none()).await.is_err());

    let invite = world.host.ticket(world.route.clone(), None).unwrap();
    joined(registry.join(&connector, &invite, &Credentials::none()).await.unwrap());

    // Going back to a shareable link makes a new one.
    world.host.set_security(SecurityMode::Link, None, false, FAST_KDF).unwrap();
    let (registry, connector) = client(&mut world, "link-off-b");
    assert!(registry.join(&connector, &old, &Credentials::none()).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn streams_echo_large_payloads_with_flow_control() {
    let mut world = world("streams");
    let (registry, connector) = client(&mut world, "streams");
    let ticket = world.host.ticket(world.route.clone(), None).unwrap();
    let session = joined(registry.join(&connector, &ticket, &Credentials::none()).await.unwrap());
    let host_side = host_session(&mut world).await;

    tokio::spawn(async move {
        while let Some(incoming) = host_side.accept_stream().await {
            assert_eq!(incoming.metadata()["service"], "echo");
            let mut stream = incoming.accept(serde_json::json!({"ok": true})).await.unwrap();
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 32 * 1024];
                loop {
                    let n = stream.read(&mut buffer).await.unwrap();
                    if n == 0 {
                        stream.shutdown().await.unwrap();
                        return;
                    }
                    stream.write_all(&buffer[..n]).await.unwrap();
                }
            });
        }
    });

    let stream = session.open_stream(Lane::Http, serde_json::json!({"kind": "tcp", "service": "echo"})).await.unwrap();
    assert_eq!(stream.metadata()["ok"], true);
    let payload: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let expected = payload.clone();
    let write = tokio::spawn(async move {
        writer.write_all(&payload).await.unwrap();
        writer.shutdown().await.unwrap();
    });
    let mut received = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), reader.read_to_end(&mut received)).await.unwrap().unwrap();
    write.await.unwrap();
    assert_eq!(received.len(), expected.len());
    assert!(received == expected, "echoed bytes differ");
}

#[tokio::test(flavor = "multi_thread")]
async fn scopes_limit_what_a_peer_may_do_and_revocation_disconnects() {
    let mut world = world("scopes");
    world
        .host
        .update(|state| {
            state.scopes = vec!["chat".into(), "media".into()];
            Ok(())
        })
        .unwrap();
    let (registry, connector) = client(&mut world, "scopes");
    let ticket = world.host.ticket(world.route.clone(), None).unwrap();
    let session = joined(registry.join(&connector, &ticket, &Credentials::none()).await.unwrap());
    let host_side = host_session(&mut world).await;
    assert_eq!(host_side.remote_scopes(), ["chat".to_string(), "media".to_string()]);

    // No "browser" scope: the host refuses HTTP streams.
    let refused = session.open_stream(Lane::Http, serde_json::json!({"service": "web"})).await;
    assert!(matches!(refused, Err(ConnectError::Denied(_))), "{refused:?}");

    // Call control and media are allowed.
    session
        .call(&CallEvent::CallState {
            call_id: "synthetic-call".into(),
            state: CallState::Invite,
            audio: true,
            video: false,
            reason: None,
        })
        .await
        .unwrap();
    let header = MediaHeader {
        kind: MediaKind::Audio,
        codec: Codec::Pcm16,
        keyframe: false,
        generation: 0,
        authorization_epoch: 0,
        source_id: 1,
        sequence: 0,
        timestamp_us: 0,
        duration_us: 10_000,
        length: 960,
        width: 0,
        height: 0,
        channels: 1,
    };
    session.send_media(MediaFrame { header, data: vec![1; 960] }, Duration::from_millis(200)).await.unwrap();
    let mut saw_call = false;
    let mut saw_media = false;
    while !(saw_call && saw_media) {
        match tokio::time::timeout(Duration::from_secs(10), host_side.next_event()).await.unwrap().unwrap() {
            SessionEvent::Call(CallEvent::CallState { state: CallState::Invite, .. }) => saw_call = true,
            SessionEvent::Media(frame) => {
                assert_eq!(frame.data.len(), 960);
                saw_media = true;
            }
            SessionEvent::Closed(reason) => panic!("closed: {reason}"),
            _ => {}
        }
    }

    // Revoking the peer closes its live session and blocks reconnection.
    world.host.revoke(session.remote_id()).ok();
    let peer_id = host_side.remote_id().to_string();
    assert!(world.host.revoke(&peer_id).is_ok());
    tokio::time::timeout(Duration::from_secs(10), session.closed()).await.unwrap();
    let host_id = ticket.endpoint_id().unwrap();
    let error = registry.reconnect(&connector, &host_id, &Credentials::none()).await.err().unwrap();
    assert_eq!(error, ConnectError::NeedsPairing);
}

#[tokio::test(flavor = "multi_thread")]
async fn changing_permissions_reconnects_with_the_same_pairing() {
    let mut world = world("updated-grant");
    let (registry, connector) = client(&mut world, "updated-guest");
    let ticket = world.host.ticket(world.route.clone(), None).unwrap();
    let host_id = ticket.endpoint_id().unwrap();
    let session = joined(registry.join(&connector, &ticket, &Credentials::none()).await.unwrap());
    let host_side = host_session(&mut world).await;
    let peer_id = host_side.remote_id().to_string();
    assert!(!host_side.permits("control"));
    world.host.set_peer_scopes(&peer_id, &["media".into(), "control".into()]).unwrap();
    let reason = tokio::time::timeout(Duration::from_secs(10), session.closed()).await.unwrap();
    assert!(!reason.contains("revoked"), "{reason}");
    let (updated, _) = registry.reconnect(&connector, &host_id, &Credentials::none()).await.unwrap();
    let new_host = host_session(&mut world).await;
    assert!(new_host.permits("control"));
    assert!(!new_host.permits("chat"));
    world.host.set_peer_scopes(&peer_id, &["media".into()]).unwrap();
    tokio::time::timeout(Duration::from_secs(10), updated.closed()).await.unwrap();
    let (_again, _) = registry.reconnect(&connector, &host_id, &Credentials::none()).await.unwrap();
    let final_host = host_session(&mut world).await;
    assert!(!final_host.permits("control"));
    assert!(final_host.permits("media"));
}

#[tokio::test(flavor = "multi_thread")]
async fn ping_measures_round_trip_time() {
    let mut world = world("ping");
    let (registry, connector) = client(&mut world, "ping");
    let ticket = world.host.ticket(world.route.clone(), None).unwrap();
    let session = joined(registry.join(&connector, &ticket, &Credentials::none()).await.unwrap());
    let _host_side = host_session(&mut world).await;
    session.ping().await.unwrap();
    loop {
        if let SessionEvent::Rtt(ms) = tokio::time::timeout(Duration::from_secs(10), session.next_event()).await.unwrap().unwrap()
        {
            assert!(ms >= 0.0);
            break;
        }
    }
    assert!(session.rtt_ms().is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn repairing_advances_generation_floor_and_preserves_peer_name() {
    let mut world = world("repair-floor");
    world.host.set_security(SecurityMode::Link, None, false, FAST_KDF).unwrap();
    let ticket = world.host.ticket(world.route.clone(), None).unwrap();

    let (registry, connector) = client(&mut world, "repair-peer");
    let first = joined(registry.join(&connector, &ticket, &Credentials::none()).await.unwrap());
    let first_host = host_session(&mut world).await;
    assert_eq!(first.generation(), 2);
    let peer_id = first_host.remote_id().to_string();
    world.host.rename_peer(&peer_id, "Synthetic Laptop").unwrap();
    first.close("done");

    // Re-pairing via the reusable link must NOT reset generation_floor to 1 or wipe the custom name!
    let second = joined(registry.join(&connector, &ticket, &Credentials::none()).await.unwrap());
    let second_host = host_session(&mut world).await;
    assert!(second.generation() > 2, "expected generation > 2, got {}", second.generation());
    assert_eq!(second_host.peer_name(), Some("Synthetic Laptop"));
    let saved = world.host.peers().into_iter().find(|(id, _)| id == &peer_id).unwrap().1;
    assert_eq!(saved.grant.authorization_epoch, 2);
    assert_eq!(saved.name.as_deref(), Some("Synthetic Laptop"));
}

#[tokio::test(flavor = "multi_thread")]
async fn reusing_a_link_keeps_a_known_devices_limits() {
    let mut world = world("limits");
    world.host.set_security(SecurityMode::Link, None, false, FAST_KDF).unwrap();
    let ticket = world.host.ticket(world.route.clone(), None).unwrap();
    let (registry, connector) = client(&mut world, "restricted");
    let first = joined(registry.join(&connector, &ticket, &Credentials::none()).await.unwrap());
    let peer = host_session(&mut world).await;
    world.host.set_peer_scopes(peer.remote_id(), &["peer".into(), "chat".into()]).unwrap();
    first.close("reconnect");
    let _second = joined(registry.join(&connector, &ticket, &Credentials::none()).await.unwrap());
    let session = host_session(&mut world).await;
    assert!(session.permits("chat"));
    assert!(!session.permits("browser"));
}
