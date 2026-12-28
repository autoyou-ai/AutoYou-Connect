// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Local WebRTC peers. Only the opt-in relay test uses a local TURN server.

use autoyou_connect_auth::store::StateDir;
use autoyou_connect_core::{
    ClientRegistry, Credentials, HostAuthority, JoinOutcome, Session, SessionEvent, SharedLink, link::MemoryNetwork,
};
use autoyou_connect_webrtc::{
    Answer, DataChannelSpec, DtlsKeyExchange, DtlsNegotiated, DtlsPolicy, Offer, RtcPeer, RtcPeerConfig, WebRtcConfig,
    upgrade_answer, upgrade_offer,
};
use autoyou_connect_wire::{Lane, PAIR_ALPN, identity::public_key};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "run in an isolated network namespace with a disposable loopback TURN service"]
async fn chat_when_only_turn_candidates_are_exchanged() {
    assert!(std::env::var_os("AUTOYOU_TEST_ROOT").is_some());
    let ice_profile = std::env::var_os("AUTOYOU_TEST_ICE_PROFILE").map(PathBuf::from);
    let list = autoyou_connect_webrtc::ice::for_profile(ice_profile.as_deref()).unwrap().unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].urls.iter().all(|url| url.starts_with("turn:127.0.0.1:")));
    fn relay_only(sdp: &str) -> String {
        assert!(sdp.contains(" typ relay"));
        sdp.lines()
            .filter(|line| !line.starts_with("a=candidate:") || line.contains(" typ relay"))
            .collect::<Vec<_>>()
            .join("\r\n")
            + "\r\n"
    }
    let config = RtcPeerConfig { local_ice: true, ice_profile, ..RtcPeerConfig::default() };
    let (sender, offer) = RtcPeer::create_offer(&config, &[DataChannelSpec::reliable("chat")]).await.unwrap();
    let (receiver, answer) = RtcPeer::accept_offer(&config, &relay_only(&offer)).await.unwrap();
    sender.accept_answer(&relay_only(&answer)).await.unwrap();
    let first = sender.channel_by_label("chat").await.unwrap();
    tokio::time::timeout(Duration::from_secs(20), async {
        first.wait_open().await.unwrap();
        let second = receiver.next_incoming_channel().await.unwrap();
        first.send_text("packet").await.unwrap();
        assert_eq!(&second.recv().await.unwrap().data[..], b"packet");
        second.send_text("raccoon").await.unwrap();
        assert_eq!(&first.recv().await.unwrap().data[..], b"raccoon");
    })
    .await
    .unwrap();
    if std::env::var_os("AUTOYOU_TEST_TURN_RENEWAL").is_some() {
        tokio::time::sleep(Duration::from_secs(315)).await;
        first.send_text("after renewal").await.unwrap();
        let second = receiver.channel_by_label("chat").await.unwrap();
        let next = tokio::time::timeout(Duration::from_secs(10), second.recv()).await.unwrap().unwrap();
        assert_eq!(&next.data[..], b"after renewal");
    }
    sender.close();
    receiver.close();
}

fn temp_dir(name: &str) -> PathBuf {
    static NEXT_ROOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT_ROOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join(format!("ayc-webrtc-{name}-{}-{}-{sequence}", std::process::id(), autoyou_connect_wire::now_ms()))
}

async fn next_chat(session: &Session) -> String {
    loop {
        match tokio::time::timeout(Duration::from_secs(15), session.next_event()).await.unwrap().unwrap() {
            SessionEvent::Chat { text, .. } => return text,
            SessionEvent::Closed(reason) => panic!("closed: {reason}"),
            _ => {}
        }
    }
}

async fn echo_and_check(client: &Session, host: &Session, bytes: usize) {
    let host = host.clone();
    tokio::spawn(async move {
        let incoming = host.accept_stream().await.unwrap();
        let mut stream = incoming.accept(serde_json::json!({})).await.unwrap();
        let mut all = Vec::new();
        stream.read_to_end(&mut all).await.unwrap();
        stream.write_all(&all).await.unwrap();
        stream.shutdown().await.unwrap();
    });
    let mut stream = client.open_stream(Lane::Http, serde_json::json!({"service": "echo"})).await.unwrap();
    let payload: Vec<u8> = (0..bytes).map(|i| (i % 241) as u8).collect();
    stream.write_all(&payload).await.unwrap();
    stream.shutdown().await.unwrap();
    let mut back = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), stream.read_to_end(&mut back)).await.unwrap().unwrap();
    assert!(back == payload, "echo mismatch ({} of {} bytes)", back.len(), payload.len());
}

#[tokio::test(flavor = "multi_thread")]
async fn pairing_and_session_over_a_webrtc_data_channel() {
    let host_root = temp_dir("host");
    let client_root = temp_dir("client");
    let host_dir = StateDir::open(&host_root).unwrap();
    let host_seed = host_dir.identity().unwrap();
    let host_id = public_key(&host_seed);
    let host = Arc::new(HostAuthority::open(host_dir, host_id, "WebRTC Host").unwrap());
    let client_dir = StateDir::open(&client_root).unwrap();
    let client_seed = client_dir.identity().unwrap();
    let registry = ClientRegistry::open(client_dir, public_key(&client_seed)).unwrap();

    let route = autoyou_connect_wire::identity::bare_ticket(&host_id).unwrap();
    let ticket = host.ticket(route.clone(), None).unwrap();
    let config = WebRtcConfig::loopback();

    // Signal 1: the offer (would be a QR code, a paste, or an HTTP POST).
    let offer = Offer::create(&config).await.unwrap();
    let offer_sdp = offer.sdp().to_string();
    // Signal 2: the answer.
    let answer = Answer::create(&config, &offer_sdp, &host_seed).await.unwrap();
    let answer_sdp = answer.sdp().to_string();

    let host_task = tokio::spawn({
        let host = host.clone();
        async move {
            let link: SharedLink = Arc::new(answer.connect().await.unwrap());
            host.admit_session(link).await.unwrap()
        }
    });
    let link: SharedLink = Arc::new(offer.connect(&answer_sdp, &client_seed, Some(host_id), PAIR_ALPN).await.unwrap());
    assert_eq!(link.info().transport, "webrtc");
    assert_eq!(link.info().path, "webrtc/dtls1.3");
    assert_eq!(link.info().key_exchange, Some("X25519MLKEM768"));
    let (client, summary) =
        registry.admit_link(link, Some(ticket.secret_bytes().unwrap()), &route, &Credentials::none()).await.unwrap();
    assert_eq!(summary.name.as_deref(), Some("WebRTC Host"));
    let host_session = tokio::time::timeout(Duration::from_secs(15), host_task).await.unwrap().unwrap();

    client.chat("hello over a data channel").await.unwrap();
    assert_eq!(next_chat(&host_session).await, "hello over a data channel");
    host_session.chat("and back").await.unwrap();
    assert_eq!(next_chat(&client).await, "and back");
    echo_and_check(&client, &host_session, 600 * 1024).await;

    client.close("done");
    let _ = std::fs::remove_dir_all(host_root);
    let _ = std::fs::remove_dir_all(client_root);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_existing_session_upgrades_to_webrtc_with_two_in_band_messages() {
    let host_root = temp_dir("up-host");
    let client_root = temp_dir("up-client");
    let network = MemoryNetwork::new();
    let host_dir = StateDir::open(&host_root).unwrap();
    let host_seed = host_dir.identity().unwrap();
    let host_id = public_key(&host_seed);
    let host = Arc::new(HostAuthority::open(host_dir, host_id, "Upgrade Host").unwrap());
    let (acceptor, route) = network.listen(host_id);
    let (tx, mut sessions) = tokio::sync::mpsc::channel(4);
    tokio::spawn(host.clone().serve(Arc::new(acceptor), tx));
    let client_dir = StateDir::open(&client_root).unwrap();
    let client_seed = client_dir.identity().unwrap();
    let registry = ClientRegistry::open(client_dir, public_key(&client_seed)).unwrap();
    let ticket = host.ticket(route.clone(), None).unwrap();
    let JoinOutcome::Session(first, _) =
        registry.join(&network.connector(public_key(&client_seed)), &ticket, &Credentials::none()).await.unwrap()
    else {
        panic!("expected session")
    };
    let host_first = sessions.recv().await.unwrap();

    // The host answers the in-band offer, then admits the new link as a
    // session of the already-paired peer.
    let config = WebRtcConfig::loopback();
    let host_task = tokio::spawn({
        let (host, host_first, config, seed) = (host.clone(), host_first.clone(), config.clone(), *host_seed);
        async move {
            let incoming = host_first.accept_stream().await.unwrap();
            assert_eq!(incoming.metadata()["kind"], "webrtc-signal");
            let link = upgrade_answer(incoming, &config, &seed).await.unwrap();
            host.admit_session(Arc::new(link)).await.unwrap()
        }
    });
    let link = upgrade_offer(&first, &config, &client_seed).await.unwrap();
    let (upgraded, _) = registry.admit_link(Arc::new(link), None, &route, &Credentials::none()).await.unwrap();
    let host_upgraded = tokio::time::timeout(Duration::from_secs(20), host_task).await.unwrap().unwrap();
    assert_eq!(upgraded.transport(), "webrtc");
    assert!(upgraded.generation() > first.generation());

    upgraded.chat("now on webrtc").await.unwrap();
    assert_eq!(next_chat(&host_upgraded).await, "now on webrtc");
    echo_and_check(&upgraded, &host_upgraded, 200 * 1024).await;

    upgraded.close("done");
    first.close("done");
    let _ = std::fs::remove_dir_all(host_root);
    let _ = std::fs::remove_dir_all(client_root);
}

#[tokio::test(flavor = "multi_thread")]
async fn dtls13_negotiation_enforcement_and_dtls12_fallback() {
    // 1. Default AutoPrefer13 <-> AutoPrefer13 negotiates pure-Rust DTLS 1.3.
    let (offer_peer, offer_sdp) =
        RtcPeer::create_offer(&RtcPeerConfig::loopback(), &[DataChannelSpec::reliable("chat")]).await.unwrap();
    let (answer_peer, answer_sdp) = RtcPeer::accept_offer(&RtcPeerConfig::loopback(), &offer_sdp).await.unwrap();
    offer_peer.accept_answer(&answer_sdp).await.unwrap();

    let ch_client = offer_peer.channel_by_label("chat").await.unwrap();
    let (client_res, server_ch) = tokio::join!(
        tokio::time::timeout(Duration::from_secs(10), ch_client.wait_open()),
        tokio::time::timeout(Duration::from_secs(10), answer_peer.next_incoming_channel()),
    );
    client_res.unwrap().unwrap();
    let ch_server = server_ch.unwrap().unwrap();
    assert_eq!(ch_server.label(), "chat");
    assert_eq!(offer_peer.dtls_version(), Some(DtlsNegotiated::Dtls13));
    assert_eq!(answer_peer.dtls_version(), Some(DtlsNegotiated::Dtls13));
    // The auto-sensing first flight carries a classical share; the DTLS 1.3
    // server asks for the post-quantum hybrid and both ends agree on it.
    assert_eq!(offer_peer.dtls_key_exchange(), Some(DtlsKeyExchange::X25519MlKem768));
    assert_eq!(answer_peer.dtls_key_exchange(), Some(DtlsKeyExchange::X25519MlKem768));
    assert!(offer_peer.dtls_key_exchange().is_some_and(DtlsKeyExchange::is_post_quantum));

    ch_client.send_text("dtls13-ping").await.unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), ch_server.recv()).await.unwrap().unwrap();
    assert!(got.is_string);
    assert_eq!(&got.data[..], b"dtls13-ping");
    offer_peer.close();
    answer_peer.close();

    // 2. Require13 <-> Require13 succeeds strictly on DTLS 1.3.
    let req13 = RtcPeerConfig::loopback().with_dtls_policy(DtlsPolicy::Require13);
    let (p1, sdp1) = RtcPeer::create_offer(&req13, &[DataChannelSpec::reliable("chat")]).await.unwrap();
    let (p2, sdp2) = RtcPeer::accept_offer(&req13, &sdp1).await.unwrap();
    p1.accept_answer(&sdp2).await.unwrap();
    let c1 = p1.channel_by_label("chat").await.unwrap();
    c1.wait_open().await.unwrap();
    assert_eq!(p1.dtls_version(), Some(DtlsNegotiated::Dtls13));
    assert_eq!(p2.dtls_version(), Some(DtlsNegotiated::Dtls13));
    // Strict DTLS 1.3 sends the hybrid share in its first (fragmented) flight.
    assert_eq!(p1.dtls_key_exchange(), Some(DtlsKeyExchange::X25519MlKem768));
    assert_eq!(p2.dtls_key_exchange(), Some(DtlsKeyExchange::X25519MlKem768));
    p1.close();
    p2.close();

    // 3. AutoPrefer13 <-> Legacy12 falls back cleanly to DTLS 1.2 for older peers.
    let leg12 = RtcPeerConfig::loopback().with_dtls_policy(DtlsPolicy::Legacy12);
    let (p3, sdp3) = RtcPeer::create_offer(&RtcPeerConfig::loopback(), &[DataChannelSpec::reliable("chat")]).await.unwrap();
    let (p4, sdp4) = RtcPeer::accept_offer(&leg12, &sdp3).await.unwrap();
    p3.accept_answer(&sdp4).await.unwrap();
    let c3 = p3.channel_by_label("chat").await.unwrap();
    c3.wait_open().await.unwrap();
    assert_eq!(p3.dtls_version(), Some(DtlsNegotiated::Dtls12));
    assert_eq!(p4.dtls_version(), Some(DtlsNegotiated::Dtls12));
    // DTLS 1.2 has no hybrid groups; ECDHE stays on X25519.
    assert_eq!(p3.dtls_key_exchange(), Some(DtlsKeyExchange::X25519));
    assert_eq!(p4.dtls_key_exchange(), Some(DtlsKeyExchange::X25519));
    p3.close();
    p4.close();

    // 4. Require13 <-> Legacy12 fails closed (never silently downgrades).
    let (p5, sdp5) = RtcPeer::create_offer(&req13, &[DataChannelSpec::reliable("chat")]).await.unwrap();
    let (p6, sdp6) = RtcPeer::accept_offer(&leg12, &sdp5).await.unwrap();
    p5.accept_answer(&sdp6).await.unwrap();
    let res = p5.wait_connected(Duration::from_secs(3)).await;
    assert!(res.is_err(), "Require13 peer must refuse Legacy12 peer");
    p5.close();
    p6.close();
}
