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
    assert!(link.starts_with("autoyou-connect://connect#t="));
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

    // A member's message reaches the host and the other member, named.
    ana.chat(&host_id, "hello space").await.unwrap();
    until("ben gets ana's message", || has_message(&ben, &host_id, "hello space", "Ana")).await;
    until("host gets ana's message", || has_message(&host, MY_SPACE, "hello space", "Ana")).await;
    host.chat(MY_SPACE, "welcome both").await.unwrap();
    until("ana gets the host's message", || has_message(&ana, &host_id, "welcome both", "Studio")).await;
    until("ben gets the host's message", || has_message(&ben, &host_id, "welcome both", "Studio")).await;

    // A rename reaches the space.
    dispatch(&ben, "rename", &json!({"name": "Ben K"})).await.unwrap();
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
    dispatch(&host, "pairing-config", &json!({"security_mode": "secure_professional"})).await.unwrap();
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
