// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Three real nodes on loopback through the app engine: a host space and two
//! members chatting together, presence, renames, automatic reconnection and
//! removal. State lives under a temporary directory (or AUTOYOU_TEST_ROOT).

use autoyou_connect::{Credentials, IrohConfig, NetworkMode};
use autoyou_connect_app::{Engine, Platform, api::dispatch, engine::MY_SPACE};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn root(name: &str) -> PathBuf {
    static NEXT_ROOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT_ROOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join(format!("ayc-app-{name}-{}-{}-{sequence}", std::process::id(), autoyou_connect::wire::now_ms()))
}

async fn engine(dir: &std::path::Path, name: &str) -> Arc<Engine> {
    let platform = Platform { shell: "test", calls_in_browser: false, os: "test" };
    let config = IrohConfig { mode: NetworkMode::Loopback, ..IrohConfig::default() };
    let engine = autoyou_connect_app::start(Some(dir.to_path_buf()), Some(config), platform, true).await.unwrap();
    engine.node.host().set_name(name).unwrap();
    engine
}

async fn until(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn has_message(engine: &Engine, conversation: &str, text: &str, from: &str) -> bool {
    engine.messages(conversation).as_array().is_some_and(|list| list.iter().any(|m| m["text"] == text && m["from_name"] == from))
}

fn space_status(engine: &Engine, host: &str) -> String {
    engine.state()["spaces"]
        .as_array()
        .and_then(|spaces| spaces.iter().find(|s| s["id"] == host))
        .and_then(|s| s["status"].as_str())
        .unwrap_or("missing")
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hosted_space_chats_together_and_stays_connected() {
    let (host_dir, ana_dir, ben_dir) = (root("host"), root("ana"), root("ben"));
    let host = engine(&host_dir, "Studio").await;
    host.set_space(true).unwrap();
    let ana = engine(&ana_dir, "Ana").await;
    let ben = engine(&ben_dir, "Ben").await;

    // Each joins with its own single-use invite link, through the UI API.
    let invite: Value = dispatch(&host, "invite", &json!({})).await.unwrap();
    let link = invite["link"].as_str().unwrap().to_string();
    assert!(link.starts_with("ay://c#1.c."));
    let preview = dispatch(&ana, "preview", &json!({"link": link})).await.unwrap();
    assert_eq!(preview["name"], "Studio");
    let joined = dispatch(&ana, "join", &json!({"link": link})).await.unwrap();
    let host_id = joined["conversation"].as_str().unwrap().to_string();
    let reuse = dispatch(&ben, "join", &json!({"link": link})).await.unwrap_err();
    assert_eq!(reuse.code, "denied", "an invite link works once");
    let second = dispatch(&host, "invite", &json!({})).await.unwrap();
    dispatch(&ben, "join", &json!({"link": second["link"]})).await.unwrap();

    // Presence: everyone sees the host and both members.
    until("host sees two members", || host.my_members().len() == 3).await;
    until("ana sees the member list", || ana.state()["spaces"][0]["members"].as_array().map(Vec::len) == Some(3)).await;

    for (device, name) in [(&ana, "Ana"), (&ben, "Ben")] {
        dispatch(&host, "rename-peer", &json!({"id":device.node.endpoint_id(),"name":name})).await.unwrap();
    }
    until("limited presence", || {
        ana.state()["spaces"][0]["members"].as_array().is_some_and(|members| members.iter().all(|m| m.get("id").is_none()))
    })
    .await;
    let readers: Vec<_> = (0..4)
        .map(|_| {
            let host = host.clone();
            tokio::task::spawn_blocking(move || {
                for _ in 0..24 {
                    let _ = host.state();
                }
            })
        })
        .collect();
    for reader in readers {
        tokio::time::timeout(Duration::from_secs(5), reader).await.unwrap().unwrap();
    }
    // A member's message reaches the host and the other member, named.
    ana.chat(&host_id, "hello space").await.unwrap();
    until("ben gets ana's message", || has_message(&ben, &host_id, "hello space", "Ana")).await;
    until("host gets ana's message", || has_message(&host, MY_SPACE, "hello space", "Ana")).await;
    host.chat(MY_SPACE, "welcome both").await.unwrap();
    until("ana gets the host's message", || has_message(&ana, &host_id, "welcome both", "Studio")).await;
    until("ben gets the host's message", || has_message(&ben, &host_id, "welcome both", "Studio")).await;

    // A rename reaches the space.
    dispatch(&ben, "rename", &json!({"name": "Ana"})).await.unwrap();
    assert!(dispatch(&host, "rename-peer", &json!({"id":ben.node.endpoint_id(),"name":"Ana"})).await.is_err());
    dispatch(&host, "rename-peer", &json!({"id":ben.node.endpoint_id(),"name":"Ben K"})).await.unwrap();
    until("host sees the new name", || host.my_members().iter().any(|m| m["name"] == "Ben K")).await;

    // Dropped connections come back by themselves.
    let ana_id = ana.node.endpoint_id();
    host.close_visitor(&ana_id);
    until("ana notices the drop", || space_status(&ana, &host_id) != "online").await;
    until("ana reconnects", || space_status(&ana, &host_id) == "online").await;
    ana.chat(&host_id, "back again").await.unwrap();
    until("ben gets the message after reconnect", || has_message(&ben, &host_id, "back again", "Ana")).await;

    // A removed device stops reconnecting and asks for a new invite.
    dispatch(&host, "revoke", &json!({"id": ana_id})).await.unwrap();
    until("ana is told to get a new invite", || space_status(&ana, &host_id) == "needs_invite").await;

    // Disconnecting on purpose is remembered and not undone by reconnects.
    dispatch(&ben, "disconnect", &json!({"id": host_id})).await.unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(space_status(&ben, &host_id), "paused");
    dispatch(&ben, "reconnect", &json!({"id": host_id})).await.unwrap();
    assert_eq!(space_status(&ben, &host_id), "online");

    let _ = Credentials::none();
    for engine in [&host, &ana, &ben] {
        engine.node.shutdown().await;
    }
    for dir in [host_dir, ana_dir, ben_dir] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[tokio::test]
async fn stopping_an_in_flight_reconnect_keeps_other_choices_intact() {
    let (host_dir, guest_dir) = (root("stop-host"), root("stop-guest"));
    let host = engine(&host_dir, "Synthetic Host").await;
    let guest = engine(&guest_dir, "Synthetic Guest").await;
    let id = host.node.endpoint_id();
    let credentials = Credentials::none();
    guest.join(&host.node.ticket(None).unwrap(), &credentials).await.unwrap();

    for action in ["pause", "role", "leave"] {
        guest.pause(&id).unwrap();
        let retry = guest.reconnect(&id, &credentials);
        tokio::pin!(retry);
        tokio::select! {
            biased;
            _ = &mut retry => panic!("the host has not answered yet"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(guest.reconnect(&id, &credentials).await.unwrap_err().code, "connecting");
        match action {
            "pause" => guest.pause(&id).unwrap(),
            "role" => {
                guest.set_role("host").unwrap();
            }
            _ => guest.leave(&id).unwrap(),
        }
        let error = tokio::time::timeout(Duration::from_secs(1), &mut retry).await.unwrap().unwrap_err();
        assert_eq!(error.code, "cancelled");
        assert!(guest.session_for(&id).is_none());
        if action == "leave" {
            assert_eq!(space_status(&guest, &id), "missing");
            assert!(guest.node.client().hosts().is_empty());
        } else {
            assert_eq!(space_status(&guest, &id), "paused");
            if action == "role" {
                guest.set_role("both").unwrap();
            }
            guest.reconnect(&id, &credentials).await.unwrap();
            assert_eq!(space_status(&guest, &id), "online");
        }
    }
    for engine in [host, guest] {
        engine.node.shutdown().await;
    }
    for dir in [host_dir, guest_dir] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn password_errors_have_codes_the_ui_can_act_on() {
    let (host_dir, guest_dir) = (root("pw-host"), root("pw-guest"));
    let host = engine(&host_dir, "Locked").await;
    dispatch(&host, "security", &json!({"mode": "password", "password": "synthetic space password"})).await.unwrap();
    let guest = engine(&guest_dir, "Guest").await;
    let link = dispatch(&host, "invite", &json!({})).await.unwrap()["link"].as_str().unwrap().to_string();
    let preview = dispatch(&guest, "preview", &json!({"link": link})).await.unwrap();
    assert_eq!(preview["needs_password"], true);
    let missing = dispatch(&guest, "join", &json!({"link": link})).await.unwrap_err();
    assert_eq!(missing.code, "password_required");
    let wrong = dispatch(&guest, "join", &json!({"link": link, "password": "synthetic wrong password"})).await.unwrap_err();
    assert_eq!(wrong.code, "denied");
    dispatch(&guest, "join", &json!({"link": link, "password": "synthetic space password"})).await.unwrap();
    // A manual resume after Disconnect may need a password. Keep automatic
    // attempts off during the prompt, including after an incorrect entry.
    let id = host.node.endpoint_id();
    dispatch(&host, "security", &json!({"mode":"password","password":"synthetic space password","every_session":true}))
        .await
        .unwrap();
    guest.pause(&id).unwrap();
    assert_eq!(guest.reconnect(&id, &Credentials::none()).await.unwrap_err().code, "password_required");
    assert_eq!(space_status(&guest, &id), "needs_password");
    let rejected = guest.reconnect(&id, &Credentials::password("synthetic incorrect")).await.unwrap_err();
    assert_eq!(rejected.code, "password_required");
    assert_eq!(space_status(&guest, &id), "needs_password");
    assert!(guest.settings().paused_hosts.contains(&id));
    guest.reconnect(&id, &Credentials::password("synthetic space password")).await.unwrap();
    assert_eq!(space_status(&guest, &id), "online");
    let short = dispatch(&host, "security", &json!({"mode": "password", "password": "short"})).await.unwrap_err();
    assert_eq!(short.code, "invalid");

    // Invite links need no password, but the other ways to connect keep theirs.
    for mode in ["invite", "link"] {
        dispatch(&host, "security", &json!({"mode": mode})).await.unwrap();
        let status = dispatch(&host, "pairing-status", &json!({})).await.unwrap();
        assert_eq!(status["host_pairing"]["security_mode"], "secure", "{mode}");
        assert_eq!(status["host_pairing"]["password_set"], true, "{mode}");
    }
    // A password left over from a choice the person moved away from changes nothing.
    dispatch(&host, "pairing-config", &json!({"security_mode": "normal"})).await.unwrap();
    for leftover in ["leftover synthetic password", "short"] {
        dispatch(&host, "security", &json!({"mode": "invite", "password": leftover})).await.unwrap();
    }
    let status = dispatch(&host, "pairing-status", &json!({})).await.unwrap();
    assert_eq!(status["host_pairing"]["security_mode"], "normal");
    // A new sharing password reaches them, but never takes a 6-digit code away or applies unasked.
    let synthetic = json!({"mode": "password", "password": "another synthetic password"});
    let locked = json!({"security_mode": "secure_professional"});
    assert_eq!(dispatch(&host, "pairing-config", &locked).await.unwrap_err().code, "setup_required");
    let enrolled = dispatch(&host, "authenticator-begin", &json!({})).await.unwrap();
    let secret = autoyou_connect::auth::totp::TotpSecret::from_base32(enrolled["secret"].as_str().unwrap()).unwrap();
    let code = secret.code_at(autoyou_connect::auth::totp::unix_seconds());
    dispatch(&host, "authenticator-confirm", &json!({"id":enrolled["id"],"code":code})).await.unwrap();
    dispatch(&host, "pairing-config", &locked).await.unwrap();
    dispatch(&host, "security", &synthetic).await.unwrap();
    let status = dispatch(&host, "pairing-status", &json!({})).await.unwrap();
    assert_eq!(status["host_pairing"]["security_mode"], "secure_professional");
    dispatch(&host, "pairing-config", &json!({"security_mode": "normal"})).await.unwrap();
    dispatch(&host, "security", &json!({"mode": "password", "every_session": true})).await.unwrap();
    let status = dispatch(&host, "pairing-status", &json!({})).await.unwrap();
    assert_eq!(status["host_pairing"]["security_mode"], "normal");
    dispatch(&host, "security", &synthetic).await.unwrap();
    let status = dispatch(&host, "pairing-status", &json!({})).await.unwrap();
    assert_eq!(status["host_pairing"]["security_mode"], "secure");
    // Adding a 6-digit code with the saved password covers them too.
    dispatch(&host, "security", &json!({"mode": "password_totp"})).await.unwrap();
    let status = dispatch(&host, "pairing-status", &json!({})).await.unwrap();
    assert_eq!(status["host_pairing"]["security_mode"], "secure_professional");
    assert_eq!(status["host_pairing"]["totp_set"], true);
    for engine in [&host, &guest] {
        engine.node.shutdown().await;
    }
    for dir in [host_dir, guest_dir] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn authenticator_requires_proof_and_rotation_is_atomic() {
    use autoyou_connect::auth::totp::{TotpSecret, unix_seconds};
    let dir = root("authenticator");
    let app = engine(&dir, "Cache").await;
    let enable = json!({"mode":"password_totp","password":"test profile password"});
    assert_eq!(dispatch(&app, "security", &enable).await.unwrap_err().code, "setup_required");
    assert!(
        dispatch(&app, "pairing-config", &json!({"security_mode":"secure_professional","totp_secret":"not valid"}))
            .await
            .is_err()
    );
    assert!(dispatch(&app, "authenticator-begin", &json!({"key":"oops"})).await.is_err());
    let start = dispatch(&app, "authenticator-begin", &json!({})).await.unwrap();
    assert!(start["qr"].as_str().unwrap().starts_with("<svg"));
    let secret = TotpSecret::from_base32(start["secret"].as_str().unwrap()).unwrap();
    let submit = |code: String| json!({"id":start["id"],"code":code});
    assert!(dispatch(&app, "authenticator-confirm", &submit("123".into())).await.is_err());
    assert_eq!(app.state()["sharing"]["code_set"], false);
    assert!(app.node.host().snapshot().password.is_none());
    let code = secret.code_at(unix_seconds());
    dispatch(&app, "authenticator-confirm", &submit(code.clone())).await.unwrap();
    assert!(dispatch(&app, "authenticator-check", &json!({"code":code})).await.is_err());
    assert_eq!(app.state()["sharing"]["code_verified"], true);
    assert!(!app.state().to_string().contains(&secret.to_base32()));
    dispatch(&app, "security", &enable).await.unwrap();
    let status = dispatch(&app, "pairing-status", &json!({})).await.unwrap();
    assert_eq!(status["host_pairing"]["totp_verified"], true);
    assert!(!status.to_string().contains(&secret.to_base32()));
    assert!(!std::fs::read_to_string(dir.join("pairing.json")).unwrap().contains(&secret.to_base32()));
    let stale = dispatch(&app, "authenticator-begin", &json!({})).await.unwrap();
    dispatch(&app, "authenticator-cancel", &json!({"id":stale["id"]})).await.unwrap();
    assert!(dispatch(&app, "authenticator-confirm", &json!({"id":stale["id"],"code":code})).await.is_err());
    let second = TotpSecret::generate().unwrap();
    let change = dispatch(&app, "authenticator-begin", &json!({"key":second.to_base32().to_lowercase()})).await.unwrap();
    let replacement = second.code_at(unix_seconds());
    let mut proof = json!({"id":change["id"],"code":replacement});
    assert!(dispatch(&app, "authenticator-confirm", &proof).await.is_err());
    assert!(app.node.host().snapshot().totp.unwrap().secret_base32 == secret.to_base32());
    proof["current_code"] = json!(secret.code_at(unix_seconds() + 30));
    dispatch(&app, "authenticator-confirm", &proof).await.unwrap();
    assert!(app.node.host().snapshot().totp.unwrap().secret_base32 == second.to_base32());
    app.node.shutdown().await;
    drop(app);
    let restarted = engine(&dir, "Cache").await;
    assert_eq!(restarted.state()["sharing"]["code_verified"], true);
    assert!(dispatch(&restarted, "authenticator-check", &json!({"code":replacement})).await.is_err());
    let fresh = second.code_at(unix_seconds() + 30);
    dispatch(&restarted, "authenticator-check", &json!({"code":fresh})).await.unwrap();
    assert!(restarted.node.host().consume_authenticator(&fresh).is_err());
    let reused =
        dispatch(&restarted, "autopair-client-hello", &json!({"password":"test profile password","code":fresh})).await.unwrap();
    let request = json!({"command":reused["command"],"sender":"test-peer"});
    let first = dispatch(&restarted, "autopair-host-handle", &request).await.unwrap();
    let offer = dispatch(&restarted, "autopair-client-offer", &json!({"hello_answer":first["reply"]})).await.unwrap();
    assert!(
        dispatch(&restarted, "autopair-host-handle", &json!({"command":offer["command"],"sender":"test-peer"})).await.is_err()
    );
    // Check the other direction too. Use a fresh test record to avoid waiting for the clock.
    restarted
        .node
        .host()
        .update(|state| {
            state.totp.as_mut().unwrap().last_step = None;
            Ok(())
        })
        .unwrap();
    let from_pair = second.code_at(unix_seconds());
    let hello = dispatch(&restarted, "autopair-client-hello", &json!({"password":"test profile password","code":from_pair}))
        .await
        .unwrap();
    let request = json!({"command":hello["command"],"sender":"test-peer"});
    let first = dispatch(&restarted, "autopair-host-handle", &request).await.unwrap();
    let offer = dispatch(&restarted, "autopair-client-offer", &json!({"hello_answer":first["reply"]})).await.unwrap();
    dispatch(&restarted, "autopair-host-handle", &json!({"command":offer["command"],"sender":"test-peer"})).await.unwrap();
    assert!(!std::fs::read_to_string(dir.join("pairing.json")).unwrap().contains("test profile password"));
    assert_eq!(autoyou_connect_app::pairing_manager::PairingSettings::load(&dir).host_password, "test profile password");
    assert!(dispatch(&restarted, "authenticator-check", &json!({"code":from_pair})).await.is_err());
    restarted.node.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn auto_pair_keeps_the_first_exchange_until_a_matching_reply_or_reset() {
    let dirs = [root("manual-host"), root("manual-guest")];
    let host = engine(&dirs[0], "Loopback Lab").await;
    let guest = engine(&dirs[1], "Cache").await;
    let settings = json!({"security_mode":"secure","password":"test profile password"});
    dispatch(&host, "pairing-config", &settings).await.unwrap();
    let begin = dispatch(&guest, "autopair-client-hello", &settings).await.unwrap();
    let first = dispatch(&host, "autopair-host-handle", &begin).await.unwrap();
    for invalid in [json!({}), json!({"security_mode":"normal"}), json!({"hello_answer":"wrong reply"})] {
        assert!(dispatch(&guest, "autopair-client-offer", &invalid).await.is_err());
    }
    let reply = json!({"hello_answer":first["reply"]});
    let offer = dispatch(&guest, "autopair-client-offer", &reply).await.unwrap();
    assert!(dispatch(&guest, "autopair-client-offer", &reply).await.is_err());
    let answer = dispatch(&host, "autopair-host-handle", &offer).await.unwrap();
    for wrong in [json!(""), first["reply"].clone(), json!("/autopair_answer\n{}")] {
        assert!(dispatch(&guest, "autopair-client-complete", &json!({"answer":wrong})).await.is_err());
    }
    let last = json!({"answer":answer["reply"]});
    let connected = dispatch(&guest, "autopair-client-complete", &last).await.unwrap();
    assert!(connected["conversation"].is_string());
    assert!(dispatch(&guest, "autopair-client-complete", &last).await.is_err());
    dispatch(&guest, "autopair-client-hello", &settings).await.unwrap();
    dispatch(&guest, "autopair-client-cancel", &json!({})).await.unwrap();
    assert!(dispatch(&guest, "autopair-client-offer", &reply).await.is_err());
    for node in [host, guest] {
        node.node.shutdown().await;
    }
    for dir in dirs {
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn imported_servers_stay_in_the_current_profile() {
    use autoyou_connect_webrtc::ice::for_profile;
    let dir = root("ice-profile");
    let app = engine(&dir, "Cache").await;
    let credentials = json!([{"urls":"stun:stun.example.org:3478"},{"urls":["turn:turn.example.org:80","turns:turn.example.org:443?transport=tcp"],"username":"fixture-user","credential":"fixture-password"}]);
    let preview = json!({"action":"preview","json":credentials.to_string()});
    let counts = dispatch(&app, "call-settings", &preview).await.unwrap();
    assert_eq!(counts, json!({"discovery":1,"relay":2,"udp":true}));
    assert!(!dir.join("call-servers.json").exists());
    let save = json!({"action":"save","json":json!({"iceServers":credentials}).to_string()});
    assert_eq!(dispatch(&app, "call-settings", &save).await.unwrap(), counts);
    assert_eq!(app.state()["settings"]["custom_calls"], true);
    assert_eq!(dispatch(&app, "call-servers", &json!({})).await.unwrap(), json!([]), "loopback suppresses all helpers");
    assert!(!app.state().to_string().contains("fixture-password"));
    assert!(for_profile(Some(&root("ice-other"))).unwrap().is_none());
    for invalid in [
        "[]",
        "sample",
        "[{\"urls\":\"turn:example.org\"}]",
        "[{\"urls\":\"stun:example.org\",\"credential\":\"fixture-password\"}]",
    ] {
        let err = dispatch(&app, "call-settings", &json!({"action":"save","json":invalid})).await.unwrap_err();
        assert!(!err.message.contains("fixture-password"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(dir.join("call-servers.json").metadata().unwrap().permissions().mode() & 0o077, 0);
    }
    let list = for_profile(Some(&dir)).unwrap().unwrap();
    assert!(list[1].credential == "fixture-password");
    assert_eq!(list[0].urls[0], "stun:stun.example.org:3478");
    dispatch(&app, "call-settings", &json!({"action":"clear"})).await.unwrap();
    assert!(for_profile(Some(&dir)).unwrap().is_none());
    app.node.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_profile_owner_accepts_live_cli_changes() {
    let dir = root("local-owner");
    let host = engine(&dir, "Host").await;
    let config = IrohConfig { mode: NetworkMode::Loopback, ..IrohConfig::default() };
    assert!(
        autoyou_connect_app::start(
            Some(dir.clone()),
            Some(config),
            Platform { shell: "test", calls_in_browser: false, os: "test" },
            true
        )
        .await
        .is_err()
    );
    let request = autoyou_connect_app::profile::request;
    let guest_dir = root("local-guest");
    let guest = engine(&guest_dir, "Guest").await;
    let invite = dispatch(&host, "invite", &json!({})).await.unwrap();
    dispatch(&guest, "join", &json!({"link":invite["link"]})).await.unwrap();
    until("guest is live", || !host.state()["visitors"].as_array().unwrap().is_empty()).await;
    let result = request(Some(&dir), "revoke", &json!({"id":guest.node.endpoint_id()})).await.unwrap().unwrap();
    assert_eq!(result["removed"], true);
    until("revoke reached running host", || host.state()["visitors"].as_array().unwrap().is_empty()).await;
    request(Some(&dir), "role", &json!({"role":"client"})).await.unwrap().unwrap();
    assert_eq!(host.state()["role"], "client");
    guest.node.shutdown().await;
    host.node.shutdown().await;
    assert!(request(Some(&dir), "role", &json!({})).await.unwrap().is_none());
    let restarted = engine(&dir, "Host").await;
    assert!(restarted.node.host().peers().is_empty());
    restarted.node.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
    let _ = std::fs::remove_dir_all(guest_dir);
}
