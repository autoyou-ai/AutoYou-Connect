// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end pure-Rust DTLS 1.3 pairing integration tests covering ALL FIVE
//! AutoYou pairing modes (both Client and Host/Server):
//! 1. Auto Pair (copy-paste): Tier A CPace (Secure Professional + TOTP), Tier B PAKE1 v2, Normal
//! 2. Local Pair: LAN HTTP `/api/autopair_hello` + `/api/autopair`
//! 3. Telegram Link: Bot API 10.0 Bot-to-Bot `AYL1` framing against a local Bot API standin
//! 4. Cloud Pair: OAuth exchange, X25519 key pinning, `/v1/server/events` + `/v1/client/events` SSE relay
//! 5. Bluetooth Pair: BLE GATT 23-byte ATT fragmentation + target identity pinning
//!
//! Uses only synthetic credentials/IDs and `AUTOYOU_TEST_ROOT`-scoped temp dirs.

use autoyou_connect_auth::totp::{TotpSecret, unix_seconds};
use autoyou_connect_pairing::autopair::{AutoPairClient, AutoPairHost, AutoPairHostConfig, AutoPairSecurityMode, SecurityTier};
use autoyou_connect_pairing::bluetooth_pair::{BluetoothPairClient, BluetoothTargetStore, MemoryBleBus};
use autoyou_connect_pairing::cloud_pair::{
    CloudPairClient, CloudPairHost, CloudPairState, generate_shared_key_material, start_oauth_login,
};
use autoyou_connect_pairing::local_pair::{LocalPairClient, LocalPairHost};
use autoyou_connect_pairing::telegram_link::{TelegramLinkClient, TelegramLinkHost, TelegramLinkHostState};
use autoyou_connect_webrtc::{DtlsKeyExchange, DtlsNegotiated, DtlsPolicy, RtcPeerConfig};
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::{Frame as HttpFrame, Incoming};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

fn test_dir(label: &str) -> PathBuf {
    static NEXT_ROOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT_ROOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("ayc-pair-{label}-{}-{}-{sequence}", std::process::id(), autoyou_connect_wire::now_ms()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_host_config(mode: AutoPairSecurityMode, pw: &str, totp_b32: Option<String>, key: &str) -> AutoPairHostConfig {
    AutoPairHostConfig {
        server_name: "Synthetic Studio Host".into(),
        server_id: "syn-host-01".into(),
        server_identity_key: key.into(),
        security_mode: mode,
        password: Zeroizing::new(pw.into()),
        totp_secret_base32: totp_b32.map(Zeroizing::new),
        ice_servers: Vec::new(),
        ice_profile: None,
        dtls_policy: DtlsPolicy::AutoPrefer13,
        loopback_only: true,
    }
}

async fn assert_dtls13_bidirectional(
    cli: &autoyou_connect_pairing::autopair::AutoPairClientResult,
    incoming_rx: &mut mpsc::Receiver<autoyou_connect_pairing::autopair::IncomingPairedSession>,
    tag: &str,
) {
    let srv = tokio::time::timeout(Duration::from_secs(15), incoming_rx.recv()).await.unwrap().unwrap();
    assert_eq!(cli.peer.dtls_version(), Some(DtlsNegotiated::Dtls13), "{tag}: client must negotiate DTLS 1.3");
    assert_eq!(srv.peer.dtls_version(), Some(DtlsNegotiated::Dtls13), "{tag}: host must negotiate DTLS 1.3");
    assert_eq!(
        cli.peer.dtls_key_exchange(),
        Some(DtlsKeyExchange::X25519MlKem768),
        "{tag}: client must agree post-quantum X25519MLKEM768"
    );
    assert_eq!(
        srv.peer.dtls_key_exchange(),
        Some(DtlsKeyExchange::X25519MlKem768),
        "{tag}: host must agree post-quantum X25519MLKEM768"
    );

    let send_c = format!("hello-from-client-{tag}");
    cli.channel.send_text(&send_c).await.unwrap();
    let got_s = tokio::time::timeout(Duration::from_secs(5), srv.channel.recv()).await.unwrap().unwrap();
    assert_eq!(std::str::from_utf8(&got_s.data).unwrap(), send_c);

    let send_s = format!("hello-from-host-{tag}");
    srv.channel.send_text(&send_s).await.unwrap();
    let got_c = tokio::time::timeout(Duration::from_secs(5), cli.channel.recv()).await.unwrap().unwrap();
    assert_eq!(std::str::from_utf8(&got_c.data).unwrap(), send_s);

    cli.peer.close();
    srv.peer.close();
}

// ---------------------------------------------------------------------------
// 1. Auto Pair (Copy-Paste): Tier A CPace + TOTP, Tier B PAKE1 v2, Normal
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn autopair_tier_a_cpace_totp_and_tier_b_pake_switch_over_dtls13() {
    let totp = TotpSecret::generate().unwrap();
    let pw = "synthetic-autopair-passphrase-2026";
    let (host, mut incoming) = AutoPairHost::new(make_host_config(
        AutoPairSecurityMode::SecureProfessional,
        pw,
        Some(totp.to_base32()),
        "idkey-autopair-1",
    ));

    // Step 1 + 2: Tier A CPace with valid TOTP
    let now = unix_seconds();
    let code1 = totp.code_at(now);
    let (hello_cmd, hs) = AutoPairClient::start_hello(pw, Some(&code1), None).unwrap();
    let hello_ans = host.handle_command("manual:1", &hello_cmd, "auto_pair", false).await.unwrap();
    let (offer_cmd, pending) =
        AutoPairClient::finish_hello_and_build_offer(&hello_ans, &hs, pw, &RtcPeerConfig::loopback()).await.unwrap();
    let answer_cmd = host.handle_command("manual:1", &offer_cmd, "auto_pair", false).await.unwrap();
    let cli = AutoPairClient::complete_answer(&answer_cmd, pending, "auto_pair", Duration::from_secs(15)).await.unwrap();
    assert_dtls13_bidirectional(&cli, &mut incoming, "autopair-cpace-totp").await;

    // Replay of the exact same TOTP code must be rejected!
    let (replay_hello, hs) = AutoPairClient::start_hello(pw, Some(&code1), None).unwrap();
    let reply = host.handle_command("manual:replay", &replay_hello, "auto_pair", false).await.unwrap();
    let (sealed, _) = AutoPairClient::finish_hello_and_build_offer(&reply, &hs, pw, &RtcPeerConfig::loopback()).await.unwrap();
    assert!(host.handle_command("manual:replay", &sealed, "auto_pair", false).await.is_err());
    assert!(host.handle_command("manual:replay", &sealed, "auto_pair", false).await.is_err());

    // Audit Finding #6 verification: switch host to Secure (no TOTP), start a Tier A hello that is abandoned,
    // then send a Tier B PAKE1 request from the SAME sender_key — must clear stale CPace & succeed!
    host.update_config(|c| c.security_mode = AutoPairSecurityMode::Secure);
    let (stale_hello, _) = AutoPairClient::start_hello(pw, None, None).unwrap();
    let _ = host.handle_command("manual:switch", &stale_hello, "auto_pair", false).await.unwrap();
    let (pake_offer, pake_pending) =
        AutoPairClient::build_direct_offer(AutoPairSecurityMode::Secure, pw, None, &RtcPeerConfig::loopback()).await.unwrap();
    let pake_ans = host.handle_command("manual:switch", &pake_offer, "auto_pair", false).await.unwrap();
    let cli2 = AutoPairClient::complete_answer(&pake_ans, pake_pending, "auto_pair", Duration::from_secs(15)).await.unwrap();
    assert_dtls13_bidirectional(&cli2, &mut incoming, "autopair-pake1").await;
}

// ---------------------------------------------------------------------------
// 2. Local Pair (Mode 4 — LAN HTTP)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn local_pair_http_cpace_dtls13_and_security_guards() {
    let pw = "synthetic-local-passphrase-2026";
    let (host, mut incoming) = AutoPairHost::new(make_host_config(AutoPairSecurityMode::Secure, pw, None, "idkey-local-1"));
    let lan_host = LocalPairHost::start("127.0.0.1:0".parse().unwrap(), host).await.unwrap();

    // Factory password is always refused client-side!
    let factory_err = LocalPairClient::pair(
        &lan_host.url(),
        "autoyou123",
        None,
        AutoPairSecurityMode::Secure,
        "cli-local-1",
        &RtcPeerConfig::loopback(),
    )
    .await;
    assert!(factory_err.is_err());

    // Non-loopback Normal mode is refused client-side!
    let lan_normal_err = LocalPairClient::pair(
        "http://192.168.1.99:8001",
        "",
        None,
        AutoPairSecurityMode::Normal,
        "cli-local-1",
        &RtcPeerConfig::loopback(),
    )
    .await;
    assert!(lan_normal_err.is_err());

    // Real Local Pair CPace -> DTLS 1.3
    let cli =
        LocalPairClient::pair(&lan_host.url(), pw, None, AutoPairSecurityMode::Secure, "cli-local-1", &RtcPeerConfig::loopback())
            .await
            .unwrap();
    assert_eq!(cli.pairing_mode, "local_pair");
    assert_dtls13_bidirectional(&cli, &mut incoming, "local-pair").await;
    lan_host.stop();
}

// ---------------------------------------------------------------------------
// 3. Telegram Link (Mode 6 — Bot API 10.0 Standin)
// ---------------------------------------------------------------------------

struct StandinBot {
    id: i64,
    username: String,
    can_communicate_with_bots: bool,
    inbox: VecDeque<(i64, Value)>,
}

struct StandinState {
    next_update_id: i64,
    bots_by_token: HashMap<String, StandinBot>,
    token_by_username: HashMap<String, String>,
}

async fn start_telegram_standin() -> (String, Arc<Mutex<StandinState>>) {
    let mut bots = HashMap::new();
    let mut by_user = HashMap::new();
    for (tok, id, uname) in [
        ("1001:HOST_SYNTH_TOKEN", 1001i64, "SynHost_Bot"),
        ("2002:CLI_SYNTH_TOKEN", 2002i64, "SynClient_Bot"),
        ("3003:ROGUE_SYNTH_TOKEN", 3003i64, "SynRogue_Bot"),
    ] {
        bots.insert(
            tok.to_string(),
            StandinBot { id, username: uname.to_string(), can_communicate_with_bots: false, inbox: VecDeque::new() },
        );
        by_user.insert(uname.to_ascii_lowercase(), tok.to_string());
    }
    let state = Arc::new(Mutex::new(StandinState { next_update_id: 1, bots_by_token: bots, token_by_username: by_user }));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shared = state.clone();

    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else { break };
            let st = shared.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let st = st.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let body: Value = serde_json::from_slice(&body_bytes).unwrap_or_else(|_| json!({}));
                        let rest = path.strip_prefix("/bot").unwrap_or_default();
                        let (token, method) = rest.split_once('/').unwrap_or(("", ""));
                        let resp_json = {
                            let mut guard = st.lock().unwrap();
                            match method {
                                "getMe" => {
                                    if let Some(b) = guard.bots_by_token.get(token) {
                                        json!({"ok": true, "result": {"id": b.id, "is_bot": true, "username": b.username, "first_name": b.username, "can_communicate_with_bots": b.can_communicate_with_bots}})
                                    } else {
                                        json!({"ok": false, "description": "Unauthorized"})
                                    }
                                }
                                "deleteWebhook" => json!({"ok": true, "result": true}),
                                "setMySettings" => {
                                    if let Some(b) = guard.bots_by_token.get_mut(token) {
                                        b.can_communicate_with_bots =
                                            body["can_communicate_with_bots"].as_bool().unwrap_or(false);
                                        json!({"ok": true, "result": true})
                                    } else {
                                        json!({"ok": false, "description": "Unauthorized"})
                                    }
                                }
                                "sendMessage" => {
                                    let chat_id =
                                        body["chat_id"].as_str().unwrap_or_default().trim_start_matches('@').to_ascii_lowercase();
                                    let text = body["text"].as_str().unwrap_or_default().to_string();
                                    let sender = guard
                                        .bots_by_token
                                        .get(token)
                                        .map(|b| (b.id, b.username.clone(), b.can_communicate_with_bots));
                                    let target_tok = guard.token_by_username.get(&chat_id).cloned();
                                    if let (Some((sid, suser, sb2b)), Some(ttok)) = (sender, target_tok) {
                                        let tb2b = guard.bots_by_token.get(&ttok).is_some_and(|b| b.can_communicate_with_bots);
                                        if !sb2b || !tb2b {
                                            json!({"ok": false, "description": "Bot-to-Bot Communication Mode not enabled on both bots"})
                                        } else {
                                            let uid = guard.next_update_id;
                                            guard.next_update_id += 1;
                                            let upd = json!({
                                                "update_id": uid,
                                                "message": {
                                                    "message_id": uid,
                                                    "from": {"id": sid, "is_bot": true, "username": suser},
                                                    "chat": {"id": sid, "type": "private"},
                                                    "text": text,
                                                }
                                            });
                                            guard.bots_by_token.get_mut(&ttok).unwrap().inbox.push_back((uid, upd));
                                            json!({"ok": true, "result": {"message_id": uid}})
                                        }
                                    } else {
                                        json!({"ok": false, "description": "chat not found"})
                                    }
                                }
                                "getUpdates" => {
                                    let offset = body["offset"].as_i64().unwrap_or(0);
                                    let mut out = Vec::new();
                                    if let Some(b) = guard.bots_by_token.get_mut(token) {
                                        while let Some((uid, _)) = b.inbox.front() {
                                            if *uid < offset {
                                                b.inbox.pop_front();
                                            } else {
                                                break;
                                            }
                                        }
                                        for (_, upd) in &b.inbox {
                                            out.push(upd.clone());
                                        }
                                    }
                                    json!({"ok": true, "result": out})
                                }
                                _ => json!({"ok": false, "description": "unknown method"}),
                            }
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(resp_json.to_string())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(sock), svc).await;
            });
        }
    });

    (format!("http://{addr}"), state)
}

#[tokio::test(flavor = "multi_thread")]
async fn telegram_link_bot_to_bot_host_and_client_over_dtls13() {
    let dir = test_dir("tg");
    let (api_base, _standin) = start_telegram_standin().await;
    let pw = "synthetic-telegram-passphrase-2026";
    let (ap_host, mut incoming) = AutoPairHost::new(make_host_config(AutoPairSecurityMode::Secure, pw, None, "idkey-tg-1"));

    let tg_host = TelegramLinkHost::start(
        "1001:HOST_SYNTH_TOKEN",
        Some(&api_base),
        TelegramLinkHostState::default(),
        Some(dir.join("telegram_link.json")),
        ap_host,
    )
    .await
    .unwrap();
    assert_eq!(tg_host.bot_username(), "SynHost_Bot");

    let tg_client = TelegramLinkClient::new("2002:CLI_SYNTH_TOKEN", Some(&api_base)).unwrap();

    // Before pairing, /ayl_ping reports enrolled=false
    let pong_before = tg_client.ping("@SynHost_Bot", Duration::from_secs(10)).await.unwrap();
    assert!(!pong_before.enrolled);
    assert!(pong_before.approval_required);
    assert_eq!(pong_before.host_username, "SynHost_Bot");

    // Nothing pairs until the owner approves the request the ping created.
    assert!(!tg_host.approve_device("9999"));
    let requests = tg_host.pending_requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].bot_id, 2002);
    assert!(tg_host.snapshot().devices.is_empty());
    assert!(tg_host.approve_device("2002"));
    assert!(tg_host.pending_requests().is_empty());

    // Full Tier A CPace pair over Bot-to-Bot AYL1 frames -> DTLS 1.3 DataChannel!
    let cli = tg_client
        .pair(
            "@SynHost_Bot",
            pw,
            None,
            AutoPairSecurityMode::Secure,
            SecurityTier::TierA,
            &RtcPeerConfig::loopback(),
            Duration::from_secs(15),
        )
        .await
        .unwrap();
    assert_eq!(cli.pairing_mode, "telegram_link");
    assert_dtls13_bidirectional(&cli, &mut incoming, "telegram-link").await;

    // After /autopair_answer, device bot is enrolled & persisted!
    let pong_after = tg_client.ping("@SynHost_Bot", Duration::from_secs(10)).await.unwrap();
    assert!(pong_after.enrolled);
    assert!(tg_host.snapshot().devices.contains_key("2002"));

    // Locking down allow_new_devices blocks rogue bots silently while keeping enrolled device working!
    tg_host.set_allow_new_devices(false);
    let rogue = TelegramLinkClient::new("3003:ROGUE_SYNTH_TOKEN", Some(&api_base)).unwrap();
    assert!(rogue.ping("@SynHost_Bot", Duration::from_secs(2)).await.is_err());
    assert!(tg_client.ping("@SynHost_Bot", Duration::from_secs(6)).await.unwrap().enrolled);

    // Only devices I add: a bot added by name is let in and pinned to its id.
    tg_host.set_policy("listed").unwrap();
    assert!(tg_host.set_policy("everyone").is_err());
    assert_eq!(tg_host.add_username("@SynRogue_Bot").unwrap(), "SynRogue_Bot");
    let _ = rogue.ping("@SynHost_Bot", Duration::from_secs(6)).await;
    assert!(tg_host.snapshot().devices.contains_key("3003"));
    assert!(tg_host.snapshot().added_usernames.is_empty());

    tg_host.stop();
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 4. Cloud Pair (Mode 3 — Mock Cloud HTTP + Dual SSE Relay)
// ---------------------------------------------------------------------------

struct MockCloudState {
    server_sse: Mutex<Option<mpsc::UnboundedSender<String>>>,
    client_sse: Mutex<HashMap<String, mpsc::UnboundedSender<String>>>,
    relay_targets: Mutex<HashMap<String, String>>,
    server_pub_key: String,
    next_relay_id: Mutex<u64>,
    client_public_key: Mutex<String>,
    credential_override: Mutex<Option<Value>>,
    inline: std::sync::atomic::AtomicBool,
    shared_access: std::sync::atomic::AtomicBool,
    waiters: Mutex<HashMap<String, tokio::sync::oneshot::Sender<String>>>,
}

async fn start_mock_cloud(server_pub_key: String) -> (String, Arc<MockCloudState>) {
    let state = Arc::new(MockCloudState {
        server_sse: Mutex::new(None),
        client_sse: Mutex::new(HashMap::new()),
        relay_targets: Mutex::new(HashMap::new()),
        server_pub_key,
        next_relay_id: Mutex::new(1),
        client_public_key: Mutex::new(String::new()),
        credential_override: Mutex::new(None),
        inline: std::sync::atomic::AtomicBool::new(false),
        shared_access: std::sync::atomic::AtomicBool::new(false),
        waiters: Mutex::new(HashMap::new()),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let shared = state.clone();

    tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = listener.accept().await else { break };
            let st = shared.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let st = st.clone();
                    async move {
                        let path = req.uri().path().to_string();
                        let query = req.uri().query().unwrap_or_default().to_string();
                        let method = req.method().clone();

                        if method == Method::GET && path == "/v1/server/events" {
                            let (tx, rx) = mpsc::unbounded_channel::<String>();
                            let _ = tx.send("event: heartbeat\ndata: {}\n\n".into());
                            *st.server_sse.lock().unwrap() = Some(tx);
                            let stream = futures_util::stream::unfold(rx, |mut r| async move {
                                r.recv().await.map(|chunk| (Ok::<_, Infallible>(HttpFrame::data(Bytes::from(chunk))), r))
                            });
                            let body: BoxBody<Bytes, Infallible> = StreamBody::new(stream).boxed();
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "text/event-stream")
                                    .body(body)
                                    .unwrap(),
                            );
                        }

                        if method == Method::GET && path == "/v1/client/events" {
                            let dev_id = query.strip_prefix("device_id=").unwrap_or("cli123456789012").to_string();
                            let (tx, rx) = mpsc::unbounded_channel::<String>();
                            let _ = tx.send("event: heartbeat\ndata: {}\n\n".into());
                            st.client_sse.lock().unwrap().insert(dev_id, tx);
                            let stream = futures_util::stream::unfold(rx, |mut r| async move {
                                r.recv().await.map(|chunk| (Ok::<_, Infallible>(HttpFrame::data(Bytes::from(chunk))), r))
                            });
                            let body: BoxBody<Bytes, Infallible> = StreamBody::new(stream).boxed();
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(header::CONTENT_TYPE, "text/event-stream")
                                    .body(body)
                                    .unwrap(),
                            );
                        }

                        let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
                        let body: Value = serde_json::from_slice(&body_bytes).unwrap_or_else(|_| json!({}));
                        let reply = match (method, path.as_str()) {
                            (Method::POST, "/v1/auth/native/session") => json!({
                                "access_token": "syn-cloud-jwt-token",
                                "user": {"email": "synthetic@example.test"}
                            }),
                            (Method::GET, "/v1/auth/oauth/providers") => json!({"providers": [
                                {"provider": "google", "enabled": true}, {"provider": "apple", "enabled": false},
                                {"provider": "github", "enabled": true}, {"provider": "microsoft", "enabled": true},
                            ]}),
                            (Method::POST, "/v1/devices/client/register") => {
                                assert!(body["deviceName"].is_string());
                                *st.client_public_key.lock().unwrap() = body["publicKey"].as_str().unwrap().to_string();
                                json!({"device_id": "cli123456789012"})
                            }
                            (Method::GET, "/v1/devices") => {
                                json!({"items": [{"id": "srv123456789012", "name": "Synthetic Studio Host", "type": "server", "is_active": true}]})
                            }
                            (Method::POST, "/v1/shared-devices/credential") => {
                                st.credential_override.lock().unwrap().clone().unwrap_or_else(|| {
                                    json!({
                                        "server_public_key": st.server_pub_key,
                                        "grant_id": "gnt123456789012",
                                        "server_device_id": body["serverDeviceId"],
                                        "client_device_id": body["clientDeviceId"],
                                        "client_public_key": *st.client_public_key.lock().unwrap(),
                                        "security_mode": "secure", "security_tier": "A",
                                    })
                                })
                            }
                            (Method::POST, "/v1/relay/pair") => {
                                let rid = {
                                    let mut n = st.next_relay_id.lock().unwrap();
                                    let cur = *n;
                                    *n += 1;
                                    format!("relay-{cur}")
                                };
                                let client_dev = body["clientDeviceId"].as_str().unwrap().to_string();
                                assert_eq!(body["serverDeviceId"], "srv123456789012");
                                assert_eq!(body["clientDeviceId"], client_dev);
                                let inline_rx = if st.inline.load(std::sync::atomic::Ordering::Relaxed) {
                                    let (tx, rx) = tokio::sync::oneshot::channel();
                                    st.waiters.lock().unwrap().insert(rid.clone(), tx);
                                    Some(rx)
                                } else {
                                    None
                                };
                                st.relay_targets.lock().unwrap().insert(rid.clone(), client_dev.clone());
                                let mut event =
                                    json!({"relay_id": rid, "client_device_id": client_dev, "payload": body["payload"]});
                                if st.shared_access.load(std::sync::atomic::Ordering::Relaxed) {
                                    event["shared_device_auth"] = json!({"grant_id": "gnt123456789012"});
                                }
                                let ev = format!("event: relay\ndata: {event}\n\n");
                                if let Some(tx) = st.server_sse.lock().unwrap().as_ref() {
                                    let _ = tx.send(ev);
                                }
                                if let Some(rx) = inline_rx {
                                    let reply = tokio::time::timeout(Duration::from_secs(10), rx).await.unwrap().unwrap();
                                    json!({"success": true, "type": "autopair_response", "data": {"autopair_response": reply, "relay_id": rid, "server_device_id": "srv123456789012"}})
                                } else {
                                    json!({"relay_id": rid})
                                }
                            }
                            (Method::POST, "/v1/relay/pair/response") => {
                                let rid = body["relay_id"].as_str().unwrap_or_default().to_string();
                                let resp_payload = body["response_payload"].as_str().unwrap_or_default().to_string();
                                if let Some(tx) = st.waiters.lock().unwrap().remove(&rid) {
                                    let _ = tx.send(resp_payload.clone());
                                }
                                if let Some(cdev) = st.relay_targets.lock().unwrap().get(&rid).cloned()
                                    && let Some(tx) = st.client_sse.lock().unwrap().get(&cdev)
                                {
                                    let ev = format!(
                                        "event: relay_response\ndata: {}\n\n",
                                        json!({"relay_id": rid, "response_payload": resp_payload})
                                    );
                                    let _ = tx.send(ev);
                                }
                                json!({"ok": true})
                            }
                            _ => json!({"ok": true}),
                        };
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(reply.to_string())).boxed())
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(sock), svc).await;
            });
        }
    });

    (format!("http://{addr}"), state)
}

#[tokio::test(flavor = "multi_thread")]
async fn cloud_pair_sse_relay_host_and_client_with_key_pinning_over_dtls13() {
    let dir = test_dir("cloud");
    let srv_keys = generate_shared_key_material().unwrap();
    let (cloud_base, _st) = start_mock_cloud(srv_keys.public_key.clone()).await;
    let pw = "synthetic-cloud-passphrase-2026";
    let (ap_host, mut incoming) = AutoPairHost::new(make_host_config(AutoPairSecurityMode::Secure, pw, None, "idkey-cloud-1"));

    let cloud_host = CloudPairHost::start(&cloud_base, "srv123456789012", "syn-srv-token", ap_host).unwrap();
    for _ in 0..40 {
        if cloud_host.is_connected() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(cloud_host.is_connected(), "CloudPairHost SSE did not connect");

    let mut init = CloudPairState::load(&dir);
    init.base_url = cloud_base.clone();
    init.auth_base_url = cloud_base.clone();
    let cloud_cli = CloudPairClient::new(dir.clone(), init);

    cloud_cli.exchange_oauth_code("syn-auth-code", "syn-pkce-verifier").await.unwrap();
    let cid = cloud_cli.register_client_device("Synthetic Laptop").await.unwrap();
    assert_eq!(cid, "cli123456789012");

    // Verify shared-device X25519 credential derivation + server public-key TOFU pinning!
    let shared_pw = cloud_cli.derive_shared_device_password("gnt123456789012", "srv123456789012").await.unwrap();
    assert!(!shared_pw.is_empty());
    assert_eq!(cloud_cli.state_snapshot().pinned_server_keys.get("srv123456789012"), Some(&srv_keys.public_key));

    // Full Cloud Pair over SSE relay + CPace -> DTLS 1.3 DataChannel!
    let cli = cloud_cli
        .pair_with_device(
            "srv123456789012",
            pw,
            None,
            AutoPairSecurityMode::Secure,
            SecurityTier::TierA,
            RtcPeerConfig::loopback(),
            Duration::from_secs(15),
        )
        .await
        .unwrap();
    assert_eq!(cli.pairing_mode, "cloud_pair");
    assert_dtls13_bidirectional(&cli, &mut incoming, "cloud-pair").await;

    // The real account service returns its answer under data.autopair_response.
    _st.inline.store(true, std::sync::atomic::Ordering::Relaxed);
    let cli = cloud_cli
        .pair_with_device(
            "srv123456789012",
            pw,
            None,
            AutoPairSecurityMode::Secure,
            SecurityTier::TierA,
            RtcPeerConfig::loopback(),
            Duration::from_secs(15),
        )
        .await
        .unwrap();
    assert_dtls13_bidirectional(&cli, &mut incoming, "cloud-inline").await;

    // A Connect host cannot enforce continuing cloud grant authority.
    // Refuse the request explicitly rather than ignoring shared_device_auth.
    _st.shared_access.store(true, std::sync::atomic::Ordering::Relaxed);
    let (_, _, response) = autoyou_connect_pairing::http_client::http_json(
        Method::POST,
        &format!("{cloud_base}/v1/relay/pair"),
        &[],
        Some(&json!({"serverDeviceId": "srv123456789012",
            "clientDeviceId": "cli123456789012", "command": "/autopair_hello", "payload": "/autopair_hello\nsynthetic"})),
        Duration::from_secs(5),
        false,
    )
    .await
    .unwrap();
    assert!(response["data"]["autopair_response"].as_str().unwrap().contains("Shared access to Connect hosts is not supported"));

    cloud_host.stop();
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn cloud_oauth_callback_contract_and_cancellation() {
    use autoyou_connect_pairing::http_client::http_request;
    let (base, _) = start_mock_cloud(String::new()).await;
    for unsupported in ["microsoft", "email", "magic", "unknown"] {
        assert!(start_oauth_login(&base, unsupported).await.err().unwrap().contains("unsupported OAuth provider"));
    }
    assert!(start_oauth_login(&base, "apple").await.err().unwrap().contains("not available"));
    for provider in ["google", "github"] {
        let mut attempt = start_oauth_login(&base, provider).await.unwrap();
        assert!(attempt.authorize_url.contains(&format!("/oauth/{provider}/start?")));
        assert!(attempt.authorize_url.contains("code_challenge_method=S256"));
        let root = attempt.callback_url.split("/autoyou-cloud-callback").next().unwrap();
        for unrelated in [
            format!("{root}/favicon.ico"),
            format!("{root}/autoyou-cloud-callback?client_state=wrong&auth_error=cancelled"),
            format!("{root}/other?client_state={}&auth_code=unrelated", attempt.client_state),
        ] {
            let response = http_request(Method::GET, &unrelated, &[], Bytes::new(), Duration::from_secs(3), false).await.unwrap();
            assert_eq!(response.status, StatusCode::BAD_REQUEST);
            assert!(matches!(attempt.code_rx.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty)));
        }
        let url = format!("{}&auth_code=synthetic-native-code", attempt.callback_url);
        let response = http_request(Method::GET, &url, &[], Bytes::new(), Duration::from_secs(3), false).await.unwrap();
        assert_eq!(response.headers[header::CACHE_CONTROL], "no-store");
        assert!(String::from_utf8_lossy(&response.body).contains("Sign-in received"));
        assert_eq!(attempt.code_rx.await.unwrap().unwrap(), "synthetic-native-code");
    }
    let attempt = start_oauth_login(&base, "google").await.unwrap();
    let url = format!("{}&auth_error=Unsupported+OAuth+provider.", attempt.callback_url);
    let response = http_request(Method::GET, &url, &[], Bytes::new(), Duration::from_secs(3), false).await.unwrap();
    assert!(String::from_utf8_lossy(&response.body).contains("Sign-in did not finish"));
    assert!(attempt.code_rx.await.unwrap().unwrap_err().contains("Unsupported OAuth provider."));

    let attempt = start_oauth_login(&base, "github").await.unwrap();
    let callback = attempt.callback_url.clone();
    drop(attempt);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(http_request(Method::GET, &callback, &[], Bytes::new(), Duration::from_secs(1), false).await.is_err());
}

#[tokio::test]
async fn shared_device_credentials_are_bound_to_the_selected_account_devices() {
    let dir = test_dir("cloud-credential-binding");
    let server = generate_shared_key_material().unwrap();
    let (base, mock) = start_mock_cloud(server.public_key.clone()).await;
    let mut state = CloudPairState::load(&dir);
    state.base_url = base;
    state.access_token = Some("synthetic-session".into());
    let client = CloudPairClient::new(dir.clone(), state);
    client.register_client_device("Synthetic client").await.unwrap();
    let valid = json!({"grant_id": "gnt123456789012", "server_device_id": "srv123456789012", "client_device_id": "cli123456789012",
        "server_public_key": server.public_key, "client_public_key": mock.client_public_key.lock().unwrap().clone(),
        "security_mode": "secure", "security_tier": "A"});
    for (field, wrong) in [
        ("grant_id", "bad123456789012"),
        ("server_device_id", "bad123456789012"),
        ("client_device_id", "bad123456789012"),
        ("client_public_key", "wrong"),
        ("security_mode", "normal"),
        ("security_tier", "B"),
    ] {
        let mut value = valid.clone();
        value[field] = json!(wrong);
        *mock.credential_override.lock().unwrap() = Some(value);
        assert!(
            client
                .derive_shared_device_password("gnt123456789012", "srv123456789012")
                .await
                .unwrap_err()
                .contains("did not match")
        );
        assert!(client.state_snapshot().pinned_server_keys.is_empty());
    }
    *mock.credential_override.lock().unwrap() = Some(valid.clone());
    client.derive_shared_device_password("gnt123456789012", "srv123456789012").await.unwrap();
    let mut changed = valid;
    changed["server_public_key"] = json!(generate_shared_key_material().unwrap().public_key);
    *mock.credential_override.lock().unwrap() = Some(changed);
    assert!(client.derive_shared_device_password("gnt123456789012", "srv123456789012").await.unwrap_err().contains("changed"));
    assert_eq!(CloudPairState::load(&dir).pinned_server_keys["srv123456789012"], server.public_key);
    client.logout().await.unwrap();
    assert!(client.state_snapshot().client_device_id.is_none());
    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 5. Bluetooth Pair (Mode 5 — BLE GATT 23-byte ATT fragmentation + Pinning)
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn bluetooth_pair_ble_gatt_fragmentation_pinning_over_dtls13() {
    let dir = test_dir("ble");
    let pw = "synthetic-ble-passphrase-2026";
    let (ap_host, mut incoming) =
        AutoPairHost::new(make_host_config(AutoPairSecurityMode::Secure, pw, None, "ble-identity-key-001"));
    // Exercise worst-case BLE 4.0 20-byte ATT payload splits across concatenated JSON frames!
    let bus = MemoryBleBus::new(ap_host.clone(), 20);
    let mut pins = BluetoothTargetStore::load(&dir);

    let cli = BluetoothPairClient::pair(
        &bus,
        "AA:BB:CC:DD:EE:01",
        "AutoYou Studio BLE",
        "ble-cli-1",
        pw,
        None,
        AutoPairSecurityMode::Secure,
        SecurityTier::TierA,
        &RtcPeerConfig::loopback(),
        Some(&mut pins),
        Duration::from_secs(15),
    )
    .await
    .unwrap();
    assert_eq!(cli.pairing_mode, "bluetooth_pair");
    assert_dtls13_bidirectional(&cli, &mut incoming, "bluetooth-pair").await;
    pins.save(&dir).unwrap();

    // If the BLE target suddenly changes its server_identity_key, BluetoothPairClient MUST refuse!
    ap_host.update_config(|c| c.server_identity_key = "ble-identity-key-TAMPERED".into());
    let mut reloaded = BluetoothTargetStore::load(&dir);
    let tampered = BluetoothPairClient::pair(
        &bus,
        "AA:BB:CC:DD:EE:01",
        "AutoYou Studio BLE",
        "ble-cli-1",
        pw,
        None,
        AutoPairSecurityMode::Secure,
        SecurityTier::TierA,
        &RtcPeerConfig::loopback(),
        Some(&mut reloaded),
        Duration::from_secs(15),
    )
    .await;
    assert!(tampered.is_err(), "changed BLE server_identity_key must fail closed");

    let _ = std::fs::remove_dir_all(dir);
}

// ---------------------------------------------------------------------------
// 6. Python AutoYou-Server/shared/* byte-for-byte wire compatibility vectors
// ---------------------------------------------------------------------------

#[test]
fn python_server_wire_compatibility_vectors() {
    // 1. PAKE1 v2 sealed TOTP generated by AutoYou-Server/shared/pairing_pake.py
    let py_pake_v2 = "pake1:eyJ2IjoyLCJwdXJwb3NlIjoiYXV0b3BhaXIiLCJrZGYiOiJwYmtkZjItc2hhMjU2IiwiaXRlcmF0aW9ucyI6NjAwMDAwLCJzYWx0IjoieldYUXJkczc2QXZSbWhjUllTX0RvZyIsImNsaWVudF9wdWIiOiJWRUtMVlIwRzB0dGJSMXd2UUU4aDR6bnlHcWlLd1Vram4wTHExczV2MzF3Iiwibm9uY2UiOiJ2Y1FMTWUxZFowR3NXXzlqIiwiY2lwaGVydGV4dCI6IjMzR3VCNlliRGZyYllxeUpzdU1kendLZjZ3NGlCNmtuekRRWEhhVHZmRUxlOUMxTUlMeDV5Vk9xM3ZuZmZwa18xWU9oZ2RFdnBrUGQyTnAtNDk1dyJ9";
    let (plain, ctx) = autoyou_connect_pairing::pake::decrypt_pake_request(py_pake_v2, "synthetic-pw-2026").unwrap();
    assert_eq!(plain, "hello-offer");
    assert_eq!(ctx.totp_code.as_deref(), Some("654321"));

    // 2. CPace hello generated by AutoYou-Server/shared/pairing_cpace.py
    let py_cpace_hello = "cpace1-hello:eyJ2IjoxLCJwdXJwb3NlIjoiYXV0b3BhaXIiLCJzaWQiOiJfRUczN3JkTG50N2FtUmpKNy0ycENnIiwieWEiOiJKTGFKa25VTll2NVFqYWhZTkhWcmFaRUc1RmtJbHliOWhRMmtlZ29uY0Y0IiwidG90cCI6IjY1NDMyMSIsImRldmljZSI6ImRldi0xIn0";
    let parsed_hello = autoyou_connect_pairing::cpace::parse_cpace_hello(py_cpace_hello).unwrap();
    assert_eq!(parsed_hello.purpose, "autopair");
    assert_eq!(parsed_hello.totp_code.as_deref(), Some("654321"));
    assert_eq!(parsed_hello.device_id.as_deref(), Some("dev-1"));
    let (ans_env, _) = autoyou_connect_pairing::cpace::build_cpace_hello_answer(&parsed_hello, "synthetic-pw-2026").unwrap();
    assert!(autoyou_connect_pairing::cpace::is_cpace_hello_answer(&ans_env));

    // 3. Shared-device X25519 KDF from AutoYou-Server/shared/shared_device_pairing.py
    let inv =
        autoyou_connect_pairing::cloud_pair::credential_invitation_id("abc123456789012", "srv123456789012", "cli123456789012")
            .unwrap();
    assert_eq!(inv, "ec71b8b3-0c23-5914-a5b4-2306d753571c");
    let auth = autoyou_connect_pairing::cloud_pair::derive_shared_authenticator(
        "QPKTL13jtR5UXADrtpd8irpof2mhVkks1mrpksLrY0s",
        "Kkh_RSjleAt-n8TAwTw9WvVzY3kkHISHO5Y2Op5SQjM",
        "h1_u85i4qzBFPl8uimPS4XfPoIhvBWiS-9xxBciMUFM",
        &inv,
    )
    .unwrap();
    assert_eq!(auth, "fvOTefXjwHTNVM85ONHRRRotUN5KFvDTGz0ft-uCPaw");

    // 4. BLE GATT frame JSON from AutoYou-Server/shared/bluetooth_pairing_protocol.py
    let ble_frames = autoyou_connect_pairing::bluetooth_pair::chunk_message(
        b"hello-ble-world-2026",
        "cli-1",
        autoyou_connect_pairing::bluetooth_pair::KIND_AUTOPAIR_REQUEST,
        Some("mid-1"),
        6,
    )
    .unwrap();
    assert_eq!(ble_frames.len(), 4);
    assert_eq!(
        std::str::from_utf8(&ble_frames[0]).unwrap(),
        r#"{"c":"cli-1","i":0,"k":"autopair_request","m":"mid-1","n":4,"p":"aGVsbG8t","v":1}"#
    );

    // 5. Telegram Link AYL1 wire frames from AutoYou-Server/shared/telegram_link.py
    let ayl1 = autoyou_connect_pairing::telegram_link::encode_frames("0123456789abcdef", "/autopair_hello\ncpace1-hello:abc", 16)
        .unwrap();
    assert_eq!(
        ayl1,
        vec![
            "AYL1 0123456789abcdef.1/2\n/autopair_hello\n".to_string(),
            "AYL1 0123456789abcdef.2/2\ncpace1-hello:abc".to_string(),
        ]
    );
}
