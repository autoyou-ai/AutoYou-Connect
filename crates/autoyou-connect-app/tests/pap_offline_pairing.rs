// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end Rust integration tests for AutoYou-Connect as the Offline Pairing
//! Protocol for Personal Agent Protocol (PAP / Poppy v1.0) and default-deny, capability-based sharing.
//!
//! Runs two real `AutoYou-Connect` engines over loopback transport with all state
//! isolated inside `AUTOYOU_TEST_ROOT` (or temp dir).

use autoyou_connect::{IrohConfig, NetworkMode};
use autoyou_connect_app::{Engine, Platform, api::dispatch};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

fn root(name: &str) -> PathBuf {
    static NEXT_ROOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT_ROOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join(format!("ayc-pap-{name}-{}-{}-{sequence}", std::process::id(), autoyou_connect::wire::now_ms()))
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
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn offline_pap_agent_sharing_scopes_and_kill_switch_over_real_link() {
    let (host_dir, guest_dir) = (root("host"), root("guest"));
    let host = engine(&host_dir, "Synthetic Mac Host").await;
    let guest = engine(&guest_dir, "Synthetic Peer Device").await;

    // 1. A standalone installation has no server catalog or configured local model.
    let matrix = dispatch(&host, "pap-agent-shares", &json!({})).await.unwrap();
    assert_eq!(matrix["policy"], "default_deny");
    let rows = matrix["agents"].as_array().unwrap();
    assert!(rows.is_empty());
    assert_eq!(rows.iter().filter(|r| r["effectively_shared"] == true).count(), 0);

    // 2. Hard-blocked agents refuse opt-in.
    for blocked in ["admin_agent", "mac_security_agent", "remote_desktop_agent", "pap_agent"] {
        let err = dispatch(&host, "pap-set-agent-share", &json!({"agent_name": blocked, "enabled": true})).await.unwrap_err();
        assert_eq!(err.code, "blocked", "expected {blocked} to be hard-blocked");
    }

    // 3. Enable page_agent (read_only) and notes_agent (ask_before_write).
    dispatch(&host, "pap-set-agent-share", &json!({"agent_name": "page_agent", "enabled": true, "access_mode": "read_only"}))
        .await
        .unwrap();
    dispatch(
        &host,
        "pap-set-agent-share",
        &json!({"agent_name": "notes_agent", "enabled": true, "access_mode": "ask_before_write"}),
    )
    .await
    .unwrap();

    // 4. ConnectTicket embeds PAP offline-pairing metadata automatically.
    let invite: Value = dispatch(&host, "invite", &json!({})).await.unwrap();
    let link = invite["link"].as_str().unwrap().to_string();
    let preview = dispatch(&guest, "preview", &json!({"link": link})).await.unwrap();
    assert_eq!(preview["pap"]["protocol"], "autoyou-offline-pair/1.0");
    assert!(preview["pap"].get("shared_agents").is_none(), "offline policies are not live capabilities");

    // 5. Guest joins host over real loopback transport.
    let joined = dispatch(&guest, "join", &json!({"link": link})).await.unwrap();
    let host_id = joined["conversation"].as_str().unwrap().to_string();
    let guest_id = guest.node.endpoint_id();

    until("host records online guest with pap capability", || host.session_for(&guest_id).is_some()).await;

    // 6. Being paired grants nothing: the owner chooses the agents for each device.
    let read = json!({
        "peer_id": host_id,
        "agent_name": "page_agent",
        "prompt": "Summarize the open tab without leaking Bearer tok_secret_123456789",
        "intent": "read"
    });
    let not_granted = dispatch(&guest, "pap-peer-invoke", &read).await.unwrap();
    assert_eq!(not_granted["status_code"], 403, "{not_granted}");
    assert_eq!(not_granted["body"]["error"], "offline_grant_scope_denied");
    until("host lists the guest as a paired device", || {
        host.state()["pap"]["offline_peers"].as_array().is_some_and(|p| p.iter().any(|x| x["peer_id"] == guest_id))
    })
    .await;
    let granted = dispatch(
        &host,
        "pap-set-peer-agents",
        &json!({"peer_id": guest_id, "allowed_agents": ["page_agent", "notes_agent", "admin_agent", "*"]}),
    )
    .await
    .unwrap();
    assert_eq!(granted["peer"]["allowed_agents"], json!(["notes_agent", "page_agent"]));

    // Without a connected AutoYou server there is no agent to run, and Connect says so.
    let no_server = dispatch(&guest, "pap-peer-invoke", &read).await.unwrap();
    assert_eq!(no_server["status_code"], 503, "{no_server}");
    assert_eq!(no_server["body"]["error"], "agent_unavailable");

    // 7. Mutating prompt against read_only page_agent is refused (403 read_only_agent_share).
    let ro_denied = dispatch(
        &guest,
        "pap-peer-invoke",
        &json!({
            "peer_id": host_id,
            "agent_name": "page_agent",
            "prompt": "Delete everything on this page",
            "intent": "read"
        }),
    )
    .await
    .unwrap();
    assert_eq!(ro_denied["status_code"], 403);
    assert_eq!(ro_denied["body"]["error"], "read_only_agent_share");

    // 8. Direct invocation of never_shareable admin_agent is hard-blocked over P2P.
    let admin_denied = dispatch(
        &guest,
        "pap-peer-invoke",
        &json!({
            "peer_id": host_id,
            "agent_name": "admin_agent",
            "prompt": "Show config",
            "intent": "read"
        }),
    )
    .await
    .unwrap();
    assert_eq!(admin_denied["status_code"], 403);
    assert_eq!(admin_denied["body"]["error"], "agent_blocked_by_safety_policy");

    // 9. A write is not put to the owner when nothing could run it.
    let write =
        json!({"peer_id": host_id, "agent_name": "notes_agent", "prompt": "Create a shopping list note", "intent": "write"});
    let write_res = dispatch(&guest, "pap-peer-invoke", &write).await.unwrap();
    assert_eq!(write_res["body"]["error"], "agent_unavailable");
    assert_eq!(dispatch(&host, "pap-approvals", &json!({})).await.unwrap()["approvals"], json!([]));

    // 10. Revoking the per-device `pap` permission denies PAP calls on the updated session!
    dispatch(&host, "permissions", &json!({"id": guest_id, "permissions": ["chat", "browser", "files", "media"]})).await.unwrap();
    let _ = dispatch(&guest, "disconnect", &json!({"id": host_id})).await;
    dispatch(&guest, "reconnect", &json!({"id": host_id})).await.unwrap();
    until("host sees guest reconnected without pap scope", || {
        host.session_for(&guest_id).is_some_and(|(_, p)| !p.session().remote_scopes().iter().any(|s| s == "pap"))
    })
    .await;
    let no_scope = dispatch(
        &guest,
        "pap-peer-invoke",
        &json!({
            "peer_id": host_id,
            "agent_name": "page_agent",
            "prompt": "Summarize after pap scope revoked",
            "intent": "read"
        }),
    )
    .await
    .unwrap();
    assert_eq!(no_scope["status_code"], 403);
    assert_eq!(no_scope["body"]["error"], "scope_denied");

    // Re-grant `pap` scope and verify kill-switch stops all shared agents immediately.
    dispatch(&host, "permissions", &json!({"id": guest_id, "permissions": ["chat", "browser", "files", "media", "pap"]}))
        .await
        .unwrap();
    let _ = dispatch(&guest, "disconnect", &json!({"id": host_id})).await;
    dispatch(&guest, "reconnect", &json!({"id": host_id})).await.unwrap();
    until("host sees guest reconnected with pap scope restored", || {
        host.session_for(&guest_id).is_some_and(|(_, p)| p.session().remote_scopes().iter().any(|s| s == "pap"))
    })
    .await;

    // Offline settings can be prepared, but cannot be offered until a provider is available.
    dispatch(&host, "pap-set-agent-share", &json!({"agent_name":"education_agent","enabled":true})).await.unwrap();
    assert_eq!(host.state()["pap"]["shared_agents_count"], 0);

    let ks = dispatch(&host, "pap-kill-switch", &json!({})).await.unwrap();
    assert!(ks["disabled_count"].as_u64().unwrap() >= 2);
    let after_ks = dispatch(
        &guest,
        "pap-peer-invoke",
        &json!({
            "peer_id": host_id,
            "agent_name": "page_agent",
            "prompt": "Summarize again",
            "intent": "read"
        }),
    )
    .await
    .unwrap();
    assert_eq!(after_ks["status_code"], 403);
    assert_eq!(after_ks["body"]["error"], "agent_not_shared");

    // 11. Audit log records sanitized events without leaking secrets.
    let audit = dispatch(&host, "pap-audit-log", &json!({"limit": 50})).await.unwrap();
    let events = audit["events"].as_array().unwrap();
    assert!(!events.is_empty());
    assert!(!audit.to_string().contains("tok_secret_123456789"));

    for e in [&host, &guest] {
        e.node.shutdown().await;
    }
    for d in [host_dir, guest_dir] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn signed_ticket_pairs_over_the_link_with_pin_limit_and_anti_replay() {
    let (host_dir, guest_dir) = (root("ticket-host"), root("ticket-guest"));
    let host = engine(&host_dir, "Airgapped Studio").await;
    let guest = engine(&guest_dir, "Synthetic Phone").await;
    let guest_id = guest.node.endpoint_id();
    let invite = async || {
        dispatch(
            &host,
            "pap-invite",
            &json!({"minutes": 15, "single_use": true, "pin": "739201", "allowed_agents": ["page_agent", "admin_agent"]}),
        )
        .await
        .unwrap()
    };
    let redeem =
        async |ticket: &str, pin: &str| dispatch(&guest, "pap-redeem-ticket", &json!({"ticket": ticket, "pin": pin})).await;

    let inv = invite().await;
    let ticket = inv["ticket"].as_str().unwrap().to_string();
    let deep_link = inv["deep_link"].as_str().unwrap().to_string();
    assert!(ticket.starts_with("aypap1."));
    assert!(deep_link.starts_with("ay://a#1.a."));
    assert!(inv["qr"].as_str().unwrap().contains("<svg"), "agent link is {} bytes", deep_link.len());
    let route = autoyou_connect::ConnectTicket::decode(inv["connect_ticket"].as_str().unwrap()).unwrap();
    assert_eq!(route.endpoint_id().unwrap(), host.node.endpoint_id());
    assert!(route.expires_at_ms.unwrap() <= autoyou_connect::wire::now_ms() + 600_000);
    assert_eq!(inv["allowed_agents"], json!(["page_agent"]));

    // Unified preview recognizes the full AY/1 agent link and checks the signature.
    let preview = dispatch(&guest, "preview", &json!({"link": deep_link})).await.unwrap();
    assert_eq!(preview["kind"], "pap-offline");
    assert_eq!(preview["require_pin"], true);
    assert_eq!(preview["organization_name"], "Airgapped Studio");
    let mut document: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(ticket.trim_start_matches("aypap1.")).unwrap()).unwrap();
    document["allowed_agents"] = json!(["cli_agent"]);
    let forged = format!("aypap1.{}", URL_SAFE_NO_PAD.encode(document.to_string()));
    assert!(dispatch(&guest, "preview", &json!({"link": forged})).await.is_err());
    assert!(redeem(&forged, "739201").await.is_err());

    // The device that made a ticket cannot use it on itself.
    assert!(dispatch(&host, "pap-redeem-ticket", &json!({"ticket": ticket, "pin": "739201"})).await.is_err());

    // Five wrong PINs end the ticket, also for the right PIN.
    for _ in 0..5 {
        assert_eq!(redeem(&deep_link, "000000").await.unwrap_err().message, "That PIN is wrong. Check it, then try again.");
    }
    assert!(redeem(&deep_link, "739201").await.unwrap_err().message.starts_with("Too many wrong PINs"));

    // The right PIN pairs the device at the other end of the link, with the agents in the ticket.
    let second = invite().await["ticket"].as_str().unwrap().to_string();
    let ok = redeem(&second, "739201").await.unwrap();
    assert_eq!(ok["allowed_agents"], json!(["page_agent"]));
    let peers = host.state()["pap"]["offline_peers"].clone();
    let paired = peers.as_array().unwrap().iter().find(|p| p["peer_id"] == guest_id).unwrap();
    assert_eq!(paired["allowed_agents"], json!(["page_agent"]));
    // Using a ticket gives the other device nothing here.
    let known = guest.state()["pap"]["offline_peers"].clone();
    assert!(known.as_array().unwrap().iter().all(|p| p["allowed_agents"] == json!([])), "{known}");

    let replay = redeem(&second, "739201").await.unwrap_err();
    assert_eq!(replay.code, "denied");
    assert!(replay.message.contains("already used"));

    let outstanding = invite().await["ticket"].as_str().unwrap().to_string();
    let rev = dispatch(&host, "pap-revoke-peer", &json!({"peer_id": guest_id})).await.unwrap();
    assert_eq!(rev["revoked"], true);
    let changed = dispatch(&host, "pap-set-peer-agents", &json!({"peer_id": guest_id, "allowed_agents": ["page_agent"]})).await;
    assert!(changed.is_err());
    assert!(redeem(&outstanding, "739201").await.is_err());
    dispatch(&host, "pap-reapprove-peer", &json!({"peer_id":guest_id})).await.unwrap();
    assert!(redeem(&outstanding, "739201").await.is_ok());

    // The same key signs after a restart, so the fingerprint people compare stays the same.
    let fingerprint = host.state()["pap"]["host_fingerprint"].clone();
    for e in [&host, &guest] {
        e.node.shutdown().await;
    }
    let again = engine(&host_dir, "Airgapped Studio").await;
    assert_eq!(again.state()["pap"]["host_fingerprint"], fingerprint);
    assert_eq!(fingerprint.as_str().unwrap().len(), 32);
    again.node.shutdown().await;
    for d in [host_dir, guest_dir] {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// Exercise the same owner and peer paths as two installations, with an isolated Ollama API.
#[tokio::test(flavor = "multi_thread")]
async fn local_chat_is_explicit_scoped_and_approved_once() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let calls = count.clone();
    let service = tokio::spawn(async move {
        while let Ok((socket, _)) = socket.accept().await {
            let calls = calls.clone();
            tokio::spawn(async move {
                let route = service_fn(move |request: Request<Incoming>| {
                    let calls = calls.clone();
                    async move {
                        let path = request.uri().path().to_string();
                        let bytes = request.collect().await.unwrap().to_bytes();
                        let reply = match path.as_str() {
                            "/api/tags" => json!({"models":[
                                {"name":"bit:tiny","size":77,"digest":"a".repeat(64),"details":{"format":"gguf"}},
                                {"name":"local:mini","size":77,"digest":"d".repeat(64),"details":{"format":"safetensors"},
                                 "capabilities":["completion","vision","thinking","tools"]},
                                {"name":"vector:mini","size":77,"digest":"9".repeat(64),"details":{"format":"safetensors"},
                                 "capabilities":["embedding"]},
                                {"name":"unknown:tiny","size":77,"digest":"e".repeat(64),"details":{"format":"other"}},
                                {"name":"remote:tiny","size":77,"digest":"f".repeat(64),"details":{"format":"safetensors"},
                                 "remote_model":"external:tiny"},
                                {"name":"net:tiny","size":77,"digest":"b".repeat(64),"remote_host":"example.invalid","details":{"format":"gguf"}},
                                {"name":"net:cloud","size":77,"digest":"c".repeat(64),"details":{"format":"gguf"}}]}),
                            "/api/show" => {
                                let query: Value = serde_json::from_slice(&bytes).unwrap();
                                let format = match query["model"].as_str() {
                                    Some("bit:tiny") => "gguf",
                                    Some("local:mini") => "safetensors",
                                    _ => panic!("unexpected model"),
                                };
                                json!({"capabilities":["completion","thinking"],"thinking":{"values":[false,true]},"details":{"format":format}})
                            }
                            "/api/chat" => {
                                let q: Value = serde_json::from_slice(&bytes).unwrap();
                                assert!(q.get("tools").is_none());
                                if q["stream"] == true {
                                    assert_eq!(q["think"], true);
                                    assert_eq!(q["model"], "bit:tiny");
                                    assert_eq!(q["messages"][1]["content"], "Say hello");
                                    calls.fetch_add(1, Ordering::SeqCst);
                                    let chunks = [
                                        json!({"message":{"role":"assistant","thinking":"never disclose"}}),
                                        json!({"message":{"role":"assistant","content":"Hello, "}}),
                                        json!({"message":{"role":"assistant","content":"world!"}}),
                                        json!({"done":true}),
                                    ];
                                    let stream = chunks.iter().map(Value::to_string).collect::<Vec<_>>().join("\n");
                                    return Ok(Response::new(Full::new(Bytes::from(stream))));
                                }
                                assert!(q["stream"] == false && q["think"] == false);
                                let reply = match q["model"].as_str() {
                                    Some("local:mini") => {
                                        assert_eq!(q["messages"].as_array().unwrap().len(), 1);
                                        assert_eq!(q["messages"][0]["role"], "user");
                                        match q["messages"][0]["content"].as_str() {
                                            Some("Private check") => "Private answer",
                                            Some("Agent check") => "Agent answer",
                                            _ => panic!("unexpected question"),
                                        }
                                    }
                                    Some("bit:tiny") => {
                                        assert_eq!(
                                            q["messages"],
                                            json!([{"role":"system","content":"Use short replies."},
                                                   {"role":"user","content":"Say hello"}])
                                        );
                                        calls.fetch_add(1, Ordering::SeqCst);
                                        "Hello, world!"
                                    }
                                    _ => panic!("unexpected chat model"),
                                };
                                json!({"done":true,"message":{"role":"assistant","content":reply}})
                            }
                            _ => panic!("unexpected endpoint"),
                        };
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(reply.to_string()))))
                    }
                });
                let _ = http1::Builder::new().serve_connection(TokioIo::new(socket), route).await;
            });
        }
    });
    let host = engine(&root("model-host"), "Captain Cache").await;
    let guest = engine(&root("model-guest"), "Bug Whisperer").await;
    let name = "connect_local_model";
    let enable = json!({"agent_name":name,"enabled":true,"access_mode":"read_only"});
    assert!(dispatch(&host, "pap-set-agent-share", &enable).await.is_err());
    let available = dispatch(&host, "pap-local-models", &json!({"port":port})).await.unwrap();
    assert_eq!(
        available["models"],
        json!([{"name":"bit:tiny","digest":"a".repeat(64)},{"name":"local:mini","digest":"d".repeat(64)}])
    );
    let query = json!({"op":"models","provider":"ollama","port":port});
    assert_eq!(dispatch(&host, "personal-agent", &query).await.unwrap(), available);
    let local = json!({"port":port,"digest":"d".repeat(64),"name":"local:mini","instructions":""});
    dispatch(&host, "pap-local-save", &json!({"model":local})).await.unwrap();
    assert_eq!(dispatch(&host, "pap-local-settings", &json!({})).await.unwrap()["model"], local);
    let private = dispatch(&host, "pap-local-test", &json!({"prompt":"Private check"})).await.unwrap();
    assert_eq!(private["text"], "Private answer");
    let setup = json!({"op":"configure","name":"Private notebook","provider":"ollama","instructions":"","model":local});
    let agent = dispatch(&host, "personal-agent", &setup).await.unwrap()["agent"].clone();
    let question = json!({"op":"ask","agent":agent,"message":"Agent check"});
    let answer = dispatch(&host, "personal-agent", &question).await.unwrap();
    assert_eq!(answer["text"], "Agent answer");
    assert_eq!(answer["ai"], true);

    let mut save = json!({"model":{"port":port,"digest":"f".repeat(64),"name":"bit:tiny","instructions":"Use short replies."}});
    assert!(dispatch(&host, "pap-local-save", &save).await.is_err());
    save["model"]["digest"] = json!("a".repeat(64));
    let options = dispatch(&host, "pap-local-options", &save).await.unwrap();
    assert_eq!(options, json!({"thinking":true,"levels":[]}));
    save["model"]["think"] = json!("auto");
    save["model"]["stream"] = json!(true);
    dispatch(&host, "pap-local-save", &save).await.unwrap();
    assert_eq!(host.state()["pap"]["shared_agents_count"], 0);
    let settings = dispatch(&host, "pap-set-agent-share", &enable).await.unwrap();
    assert_eq!(settings["access_mode"], "ask_every_call");
    let ticket = dispatch(&host, "pap-invite", &json!({})).await.unwrap();
    assert_eq!(ticket["allowed_agents"], json!([name]));
    let joined = dispatch(&guest, "pap-redeem-ticket", &json!({"ticket":ticket["ticket"]})).await.unwrap();
    let id = joined["conversation"].clone();
    until("live offer", || guest.state()["pap"]["offline_peers"].to_string().contains(name)).await;
    let info = guest.state()["pap"].to_string();
    assert!(!info.contains("short replies") && !info.contains("bit:tiny"));
    let mut events = guest.events.subscribe();
    let mut q = json!({"agent_name":name,"peer_id":id,"prompt":"Say hello","stream_id":"test-question"});
    let challenge = dispatch(&guest, "pap-peer-invoke", &q).await.unwrap();
    assert_eq!(challenge["body"]["error"], "approval_required", "{challenge}");
    assert_eq!(count.load(Ordering::SeqCst), 0);
    let key = challenge["body"]["operation"]["operation_id"].clone();
    dispatch(&host, "pap-decide-approval", &json!({"approval_id":key,"decision":"approved"})).await.unwrap();
    q["approval_id"] = key;
    let reply = dispatch(&guest, "pap-peer-invoke", &q).await.unwrap();
    assert_eq!(reply["body"]["text"], "Hello, world!", "{reply}");
    let mut previews = Vec::new();
    while let Ok(e) = events.try_recv() {
        if e["type"] == "model-preview" {
            previews.push(e);
        }
    }
    assert_eq!(
        previews,
        vec![
            json!({"type":"model-preview","stream_id":"test-question","thinking":true,"text":""}),
            json!({"type":"model-preview","stream_id":"test-question","thinking":false,"text":"Hello,"}),
        ]
    );
    assert_eq!(dispatch(&guest, "pap-peer-invoke", &q).await.unwrap()["status_code"], 409);
    save["model"]["instructions"] = json!("Use longer replies.");
    dispatch(&host, "pap-local-save", &save).await.unwrap();
    assert_eq!(host.state()["pap"]["shared_agents_count"], 0);
    until("withdrawn live offer", || !guest.state()["pap"]["offline_peers"].to_string().contains(name)).await;
    dispatch(&host, "pap-set-agent-share", &enable).await.unwrap();
    assert_eq!(dispatch(&guest, "pap-peer-invoke", &q).await.unwrap()["body"]["error"], "offline_grant_scope_denied");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    dispatch(&host, "pap-local-save", &json!({"remove":true})).await.unwrap();
    assert!(host.pap.sharing_matrix().is_empty());
    for engine in [&guest, &host] {
        engine.node.shutdown().await;
    }
    service.abort();
}

/// llama-server can return reasoning separately or use an inline template.
/// A malformed SSE response must leave the conversation unchanged.
#[tokio::test]
async fn personal_agent_streams_llama_answers_only() {
    use bytes::Bytes;
    use http_body_util::{BodyExt, Full};
    use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let service = tokio::spawn(async move {
        while let Ok((connection, _)) = socket.accept().await {
            let route = service_fn(|request: Request<Incoming>| async move {
                let response = match request.uri().path() {
                    "/v1/models" => json!({"data":[{"id":"example","owned_by":"llamacpp"}]}).to_string(),
                    "/v1/chat/completions" => {
                        let q: Value = serde_json::from_slice(&request.collect().await.unwrap().to_bytes()).unwrap();
                        assert_eq!(q["stream"], true);
                        assert_eq!(q["reasoning_format"], "deepseek");
                        let expected = match q["messages"].as_array().unwrap().last().unwrap()["content"].as_str().unwrap() {
                            "On" => json!(true),
                            "Off" => json!(false),
                            "Auto" => Value::Null,
                            "Interrupted" => {
                                return Ok(Response::new(Full::new(Bytes::from(
                                    "data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n",
                                ))));
                            }
                            _ => panic!("unexpected prompt"),
                        };
                        assert_eq!(q["chat_template_kwargs"]["enable_thinking"], expected);
                        concat!(
                            "data: {\"choices\":[{\"delta\":{\"reasoning_content\":\"secret\"}}]}\n\n",
                            "data: {\"choices\":[{\"delta\":{\"content\":\"<thi\"}}]}\n\n",
                            "data: {\"choices\":[{\"delta\":{\"content\":\"nk>internal</think>Good\"}}]}\n\n",
                            "data: {\"choices\":[{\"delta\":{\"content\":\" morning\"}}]}\n\n",
                            "data: [DONE]\n\n"
                        )
                        .to_string()
                    }
                    _ => panic!("unexpected route"),
                };
                Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(response))))
            });
            let _ = http1::Builder::new().serve_connection(TokioIo::new(connection), route).await;
        }
    });
    let host = engine(&root("llama"), "Synthetic Host").await;
    for (question, think) in [("Auto", json!("auto")), ("On", json!(true)), ("Off", json!(false))] {
        let setup = json!({"op":"configure","name":question,"provider":"llama",
            "model":{"port":port,"name":"example","think":think,"stream":true}});
        let agent = dispatch(&host, "personal-agent", &setup).await.unwrap()["agent"].clone();
        let mut events = host.events.subscribe();
        let request = json!({"op":"ask","message":question,"agent":agent,"stream_id":"sample"});
        let answer = dispatch(&host, "personal-agent", &request).await.unwrap();
        assert_eq!(answer["text"], "Good morning");
        let mut visible = false;
        while let Ok(e) = events.try_recv() {
            if e["type"] == "model-preview" {
                assert!("Good morning".starts_with(e["text"].as_str().unwrap()));
                visible |= e["text"] == "Good";
            }
        }
        assert!(visible);
        let broken = json!({"op":"ask","message":"Interrupted","agent":agent,"stream_id":"sample2"});
        assert!(dispatch(&host, "personal-agent", &broken).await.is_err());
        let opened = dispatch(&host, "personal-agent", &json!({"op":"open","agent":agent})).await.unwrap();
        assert_eq!(opened["messages"].as_array().unwrap().len(), 2);
        assert_eq!(opened["messages"][1]["content"], "Good morning");
    }
    host.node.shutdown().await;
    service.abort();
}
