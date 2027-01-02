// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end integration tests for:
//! 1. Bidirectional file & media transfers across P2P and hosted Spaces (including
//!    streaming binary upload, Space fan-out, SHA-256 verification, HTTP 206 `Range`
//!    streaming, and dynamic `both`/`host`/`client` role switching).
//! 2. Full `AutoYou-Server` client mode: PBKDF2-Fernet encrypted `/otp` decoding,
//!    `/auth` + `/signal` WebRTC SCTP `"chat"` DataChannel negotiation, multi-chunk
//!    `chunk` + `chunk_ack` sliding-window messaging, local HTTP-via-SCTP secure
//!    remote web proxy (including `AYB1` binary streaming), and bidirectional
//!    `/_autoyou/chat-files/v1` file transfers.
//!
//! All state and files stay strictly inside temporary test directories (`AUTOYOU_TEST_ROOT`)
//! with synthetic identifiers and synthetic passphrases.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use autoyou_connect::{IrohConfig, NetworkMode};
use autoyou_connect_app::{Engine, Platform, api::dispatch, dashboard, engine::MY_SPACE};
use autoyou_connect_webrtc::{DtlsKeyExchange, DtlsNegotiated, RtcChannel, RtcMessage, RtcPeer, RtcPeerConfig};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE},
};
use bytes::{Bytes, BytesMut};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use ring::{hmac, pbkdf2};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};

fn test_root(label: &str) -> PathBuf {
    static NEXT_ROOT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let sequence = NEXT_ROOT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("ayc-xfer-{label}-{}-{}-{sequence}", std::process::id(), autoyou_connect::wire::now_ms()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn hex_sha256(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

async fn start_engine(dir: &Path, name: &str) -> Arc<Engine> {
    let platform = Platform { shell: "test", calls_in_browser: false, os: "test" };
    let config = IrohConfig { mode: NetworkMode::Loopback, ..IrohConfig::default() };
    let eng = autoyou_connect_app::start(Some(dir.to_path_buf()), Some(config), platform, true).await.unwrap();
    eng.node.host().set_name(name).unwrap();
    eng
}

async fn until(what: &str, check: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(25);
    while !check() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn peer_link_disconnect_removes_online_state_and_web_proxy_on_both_computers() {
    for disconnect_host in [true, false] {
        let host_dir = test_root(if disconnect_host { "disconnect-host" } else { "disconnect-guest" });
        let guest_dir = host_dir.join("guest");
        let host = start_engine(&host_dir, "Synthetic host").await;
        let guest = start_engine(&guest_dir, "Synthetic guest").await;
        let offer = dispatch(&guest, "peer-link-offer", &json!({})).await.unwrap();
        let answer =
            dispatch(&host, "peer-link-accept", &json!({"message": offer["share_url"], "authenticator": offer["authenticator"]}))
                .await
                .unwrap();
        let joined = dispatch(&guest, "peer-link-complete", &json!({"answer": answer["share_url"]})).await.unwrap();
        let conversation = joined["conversation"].as_str().unwrap();
        until("incoming Peer Link", || !host.state()["visitors"].as_array().unwrap().is_empty()).await;
        let device = host.state()["devices"][0].clone();
        assert!(!device["permissions"].as_array().unwrap().iter().any(|s| s == "browser" || s == "proxy"));
        assert!(
            dispatch(&host, "permissions", &json!({"id":device["id"],"pairing_session":0,"permissions":["browser"]}))
                .await
                .is_err()
        );
        dispatch(
            &host,
            "permissions",
            &json!({"id":device["id"],"pairing_session":device["pairing_session"],"permissions":["browser","chat"]}),
        )
        .await
        .unwrap();
        until("online computer and proxy", || {
            guest.state()["spaces"]
                .as_array()
                .unwrap()
                .iter()
                .any(|space| space["id"] == conversation && space["status"] == "online" && space["proxy_url"].is_string())
        })
        .await;
        if disconnect_host {
            let visitor = host.state()["visitors"][0]["id"].as_str().unwrap().to_string();
            dispatch(&host, "close-visitor", &json!({"id": visitor})).await.unwrap();
        } else {
            dispatch(&guest, "disconnect", &json!({"id": conversation})).await.unwrap();
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                let state = guest.state();
                let row = state["spaces"].as_array().unwrap().iter().find(|row| row["id"] == conversation).unwrap();
                if row["status"] != "online"
                    && row["session"].is_null()
                    && row["rtt_ms"].is_null()
                    && row["proxy_url"].is_null()
                    && host.state()["visitors"].as_array().unwrap().is_empty()
                {
                    assert!(!state["forwards"].as_array().unwrap().iter().any(|entry| entry["conversation"] == conversation));
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("disconnect left a ghost online computer or a stale web proxy");
        for engine in [&host, &guest] {
            engine.node.shutdown().await;
        }
        let _ = std::fs::remove_dir_all(host_dir);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn replacing_a_peer_link_does_not_let_the_old_reader_remove_the_new_session() {
    let root = test_root("replace-peer-link");
    let host = start_engine(&root, "Synthetic host").await;
    let guest = start_engine(&root.join("guest"), "Synthetic guest").await;
    let mut previous_session = Value::Null;
    let mut conversation = String::new();
    for _ in 0..2 {
        let offer = dispatch(&guest, "peer-link-offer", &json!({})).await.unwrap();
        let answer =
            dispatch(&host, "peer-link-accept", &json!({"message": offer["share_url"], "authenticator": offer["authenticator"]}))
                .await
                .unwrap();
        let joined = dispatch(&guest, "peer-link-complete", &json!({"answer": answer["share_url"]})).await.unwrap();
        assert_ne!(joined["session"], previous_session);
        previous_session = joined["session"].clone();
        conversation = joined["conversation"].as_str().unwrap().to_string();
    }
    until("only the replacement visitor", || host.state()["visitors"].as_array().unwrap().len() == 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let state = guest.state();
    let row = state["spaces"].as_array().unwrap().iter().find(|row| row["id"] == conversation).unwrap();
    assert_eq!(row["status"], "online");
    assert_eq!(row["session"], previous_session);
    dispatch(&guest, "disconnect", &json!({"id": conversation})).await.unwrap();
    until("replacement disconnected", || host.state()["visitors"].as_array().unwrap().is_empty()).await;
    for engine in [&host, &guest] {
        engine.node.shutdown().await;
    }
    let _ = std::fs::remove_dir_all(root);
}

async fn raw_http(
    addr: SocketAddr,
    method: Method,
    path_and_query: &str,
    headers: &[(&str, &str)],
    body: Bytes,
) -> (StatusCode, http::HeaderMap, Bytes) {
    let stream = TcpStream::connect(addr).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let mut builder =
        Request::builder().method(method).uri(path_and_query).header(header::HOST, format!("127.0.0.1:{}", addr.port()));
    for (k, v) in headers {
        builder = builder.header(*k, *v);
    }
    let req = builder.body(Full::new(body)).unwrap();
    let resp = sender.send_request(req).await.unwrap();
    let status = resp.status();
    let hdrs = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, hdrs, bytes)
}

fn find_completed_transfer(engine: &Engine, filename: &str, expected_sha: &str) -> Option<Value> {
    let list = engine.transfers.list(None);
    list.into_iter().find(|t| {
        t["filename"] == filename
            && t["status"] == "completed"
            && t["verified"] == true
            && t["sha256"].as_str().is_some_and(|s| s.eq_ignore_ascii_case(expected_sha))
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn bidirectional_file_and_media_transfers_space_fanout_range_and_roles() {
    let (host_dir, ana_dir, ben_dir, work_dir) = (test_root("host"), test_root("ana"), test_root("ben"), test_root("files"));
    let host = start_engine(&host_dir, "Studio").await;
    host.set_space(true).unwrap();
    let ana = start_engine(&ana_dir, "Ana").await;
    let ben = start_engine(&ben_dir, "Ben").await;

    let ana_dash = dashboard::serve(ana.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let ben_dash = dashboard::serve(ben.clone(), "127.0.0.1:0".parse().unwrap()).await.unwrap();
    let ana_addr: SocketAddr = format!("127.0.0.1:{}", ana_dash.port).parse().unwrap();
    let ben_addr: SocketAddr = format!("127.0.0.1:{}", ben_dash.port).parse().unwrap();

    let (_, page, _) = raw_http(ana_addr, Method::GET, "/", &[], Bytes::new()).await;
    let policy = page["content-security-policy"].to_str().unwrap();
    assert!(policy.contains("script-src 'self';") && policy.contains("frame-ancestors 'none'"), "{policy}");

    // 1. Dynamic runtime role switching: switching Studio to `client` blocks incoming joins without restart.
    let inv_blocked = dispatch(&host, "invite", &json!({})).await.unwrap()["link"].as_str().unwrap().to_string();
    dispatch(&host, "role", &json!({"role": "client"})).await.unwrap();
    assert_eq!(host.state()["role"], "client");
    let blocked_err = dispatch(&ana, "join", &json!({"link": inv_blocked})).await.unwrap_err();
    assert!(matches!(blocked_err.code, "unreachable" | "denied"));

    // Restore `both` mode so Studio accepts peers while also acting as a client when needed.
    dispatch(&host, "role", &json!({"role": "both"})).await.unwrap();
    assert_eq!(host.state()["role"], "both");

    let inv1 = dispatch(&host, "invite", &json!({})).await.unwrap()["link"].as_str().unwrap().to_string();
    let joined_ana = dispatch(&ana, "join", &json!({"link": inv1})).await.unwrap();
    let host_id = joined_ana["conversation"].as_str().unwrap().to_string();

    let inv2 = dispatch(&host, "invite", &json!({})).await.unwrap()["link"].as_str().unwrap().to_string();
    dispatch(&ben, "join", &json!({"link": inv2})).await.unwrap();

    until("all three space members online", || host.my_members().len() == 3).await;

    // 2. Streaming binary upload from Ana (`POST /api/upload`) -> fanned out by Studio to Ben!
    let mut video_bytes = vec![0u8; 320 * 1024];
    for (idx, b) in video_bytes.iter_mut().enumerate() {
        *b = ((idx * 31 + 17) & 0xff) as u8;
    }
    let video_sha = hex_sha256(&video_bytes);
    let upload_path =
        format!("/api/upload?conversation={host_id}&filename=demo_clip.mp4&mime=video%2Fmp4&kind=video&caption=Synthetic%20clip");
    let (up_status, _, up_body) = raw_http(
        ana_addr,
        Method::POST,
        &upload_path,
        &[("x-connect-token", &ana_dash.token), ("content-type", "application/octet-stream")],
        Bytes::from(video_bytes.clone()),
    )
    .await;
    assert_eq!(up_status, StatusCode::OK, "upload failed: {}", String::from_utf8_lossy(&up_body));

    until("Studio receives and SHA-256-verifies demo_clip.mp4", || {
        find_completed_transfer(&host, "demo_clip.mp4", &video_sha).is_some()
    })
    .await;
    until("Ben receives fanned-out demo_clip.mp4 with verified SHA-256", || {
        find_completed_transfer(&ben, "demo_clip.mp4", &video_sha).is_some()
    })
    .await;

    // 3. Verify HTTP 206 Partial Content `Range` scrubbing on Ben's local media server!
    let ben_xfer = find_completed_transfer(&ben, "demo_clip.mp4", &video_sha).unwrap();
    let ben_fid = ben_xfer["id"].as_str().unwrap();
    let (range_status, range_hdrs, range_body) = raw_http(
        ben_addr,
        Method::GET,
        &format!("/api/file/{ben_fid}?token={}", ben_dash.token),
        &[("range", "bytes=1000-2047")],
        Bytes::new(),
    )
    .await;
    assert_eq!(range_status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_hdrs.get(header::CONTENT_RANGE).and_then(|h| h.to_str().ok()),
        Some(format!("bytes 1000-2047/{}", video_bytes.len()).as_str())
    );
    assert_eq!(&range_body[..], &video_bytes[1000..=2047]);

    let saved_folder = ben_dir.join("Saved Media");
    tokio::fs::create_dir_all(&saved_folder).await.unwrap();
    #[cfg(unix)]
    let requested_folder = {
        let alias = ben_dir.join("Downloads");
        std::os::unix::fs::symlink(&saved_folder, &alias).unwrap();
        alias
    };
    #[cfg(not(unix))]
    let requested_folder = saved_folder.clone();
    let exported = dispatch(&ben, "export-file", &json!({"id":ben_fid,"directory":requested_folder})).await.unwrap();
    let exported = PathBuf::from(exported["path"].as_str().unwrap());
    assert_eq!(exported.parent(), Some(saved_folder.canonicalize().unwrap().as_path()));
    assert_eq!(exported.file_name().unwrap(), "demo_clip.mp4");
    assert_eq!(tokio::fs::read(&exported).await.unwrap(), video_bytes);

    // 4. Reverse direction: Host (`Studio`) sends a voice note to `MY_SPACE` -> delivered to both Ana and Ben!
    let mut voice_bytes = vec![0u8; 192 * 1024];
    for (idx, b) in voice_bytes.iter_mut().enumerate() {
        *b = ((idx * 73 + 9) & 0xff) as u8;
    }
    let voice_sha = hex_sha256(&voice_bytes);
    let voice_path = work_dir.join("voice_note.webm");
    std::fs::write(&voice_path, &voice_bytes).unwrap();

    dispatch(
        &host,
        "send-file",
        &json!({
            "conversation": MY_SPACE,
            "path": voice_path.to_string_lossy(),
            "filename": "voice_note.webm",
            "mime": "audio/webm",
            "kind": "voice",
            "caption": "Voice check",
            "duration_ms": 4200
        }),
    )
    .await
    .unwrap();

    until("Ana receives Studio's voice_note.webm", || find_completed_transfer(&ana, "voice_note.webm", &voice_sha).is_some())
        .await;
    until("Ben receives Studio's voice_note.webm", || find_completed_transfer(&ben, "voice_note.webm", &voice_sha).is_some())
        .await;

    for eng in [&host, &ana, &ben] {
        eng.node.shutdown().await;
    }
    for dir in [host_dir, ana_dir, ben_dir, work_dir] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

// ---------- Mock `AutoYou-Server` for SCTP + `/otp` + Proxy + File Transfer Test ----------

fn build_encrypted_otp_envelope(url: &str, otp: &str, password: &str) -> String {
    let payload = json!({
        "url": url,
        "otp": otp,
        "mode": "secure"
    })
    .to_string();
    let salt = [0x42u8; 16];
    let iv = [0x24u8; 16];
    let mut derived = [0u8; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, NonZeroU32::new(600_000).unwrap(), &salt, password.as_bytes(), &mut derived);

    let raw = payload.as_bytes();
    let pad = 16 - (raw.len() % 16);
    let mut padded = Vec::with_capacity(raw.len() + pad);
    padded.extend_from_slice(raw);
    padded.extend(std::iter::repeat_n(pad as u8, pad));

    let cipher = Aes128::new_from_slice(&derived[16..32]).unwrap();
    let mut ciphertext = Vec::with_capacity(padded.len());
    let mut prev = iv;
    for chunk in padded.chunks(16) {
        let mut blk = [0u8; 16];
        for i in 0..16 {
            blk[i] = chunk[i] ^ prev[i];
        }
        let ga = GenericArray::from_mut_slice(&mut blk);
        cipher.encrypt_block(ga);
        ciphertext.extend_from_slice(&blk);
        prev = blk;
    }

    let mut signed = Vec::with_capacity(1 + 8 + 16 + ciphertext.len());
    signed.push(0x80); // Fernet version
    signed.extend_from_slice(&(1_735_000_000u64).to_be_bytes());
    signed.extend_from_slice(&iv);
    signed.extend_from_slice(&ciphertext);

    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, &derived[..16]);
    let tag = hmac::sign(&signing_key, &signed);

    let mut envelope = Vec::with_capacity(16 + signed.len() + 32);
    envelope.extend_from_slice(&salt);
    envelope.extend_from_slice(&signed);
    envelope.extend_from_slice(tag.as_ref());

    format!("/otp {}", URL_SAFE.encode(envelope))
}

struct MockServerState {
    expected_auth_hash: String,
    received_chats: Mutex<Vec<String>>,
    uploaded_files: Mutex<HashMap<String, Vec<u8>>>,
    verified_uploads: Mutex<HashMap<String, String>>,
    server_files: Mutex<HashMap<String, (String, Vec<u8>)>>,
    /// Personal Agent Protocol messages this server received.
    pap_messages: Mutex<Vec<Value>>,
    peers: Mutex<Vec<Arc<RtcPeer>>>,
}

fn sctp_envelope(msg_type: &str, req_id: Option<&str>, payload: Value) -> Value {
    let mid = req_id.map(str::to_string).unwrap_or_else(|| format!("srv_{}", autoyou_connect::wire::now_ms()));
    json!({
        "header": {
            "version": "1.0",
            "message_id": mid,
            "message_type": msg_type,
            "timestamp": autoyou_connect::wire::now_ms() as f64 / 1000.0,
            "sender_id": "syn-lab-01",
            "recipient_id": "client",
        },
        "payload": payload,
    })
}

async fn send_mock_sctp_json(dc: &RtcChannel, msg: &Value) {
    let raw = serde_json::to_vec(msg).unwrap();
    if raw.len() <= 12 * 1024 {
        let text = String::from_utf8(raw).unwrap();
        let _ = dc.send_text(&text).await;
        return;
    }
    // Exercise multi-chunk server -> client framing (`chunk` envelopes)!
    let checksum = hex_sha256(&raw);
    let chunk_size = 10 * 1024;
    let total_chunks = raw.len().div_ceil(chunk_size);
    let chunk_id = format!("srvchunk_{}", autoyou_connect::wire::now_ms());
    for (idx, slice) in raw.chunks(chunk_size).enumerate() {
        let env = json!({
            "header": {
                "version": "1.0",
                "message_id": format!("{chunk_id}_{idx}"),
                "message_type": "chunk",
                "timestamp": autoyou_connect::wire::now_ms() as f64 / 1000.0,
                "sender_id": "syn-lab-01",
            },
            "chunk_info": {
                "chunk_id": chunk_id,
                "total_chunks": total_chunks,
                "chunk_index": idx,
                "chunk_size": slice.len(),
                "total_size": raw.len(),
                "checksum": checksum,
            },
            "payload": {
                "chunk_data_b64": STANDARD.encode(slice),
                "original_message_id": msg["header"]["message_id"],
            }
        });
        let _ = dc.send_text(&env.to_string()).await;
    }
}

fn encode_ayb1_response_frame(req_id: &str, seq: u32, payload: &[u8]) -> BytesMut {
    let id_bytes = req_id.as_bytes();
    let mut buf = BytesMut::with_capacity(10 + id_bytes.len() + payload.len());
    buf.extend_from_slice(b"AYB1");
    buf.extend_from_slice(&[1u8, id_bytes.len() as u8]);
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(id_bytes);
    buf.extend_from_slice(payload);
    buf
}

type PendingChunkEntry = (usize, String, BTreeMap<usize, Vec<u8>>);

async fn run_mock_datachannel(dc: RtcChannel, state: Arc<MockServerState>) {
    let mut pending_chunks: HashMap<String, PendingChunkEntry> = HashMap::new();
    while let Some(RtcMessage { is_string, data }) = dc.recv().await {
        if !is_string {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&data) else { continue };
        let Ok(parsed) = serde_json::from_str::<Value>(text) else { continue };
        let mtype = parsed["header"]["message_type"].as_str().unwrap_or_default();

        let assembled = if mtype == "chunk" {
            let ci = &parsed["chunk_info"];
            let cid = ci["chunk_id"].as_str().unwrap_or_default().to_string();
            let idx = ci["chunk_index"].as_u64().unwrap_or(0) as usize;
            let total = ci["total_chunks"].as_u64().unwrap_or(1) as usize;
            let csum = ci["checksum"].as_str().unwrap_or_default().to_string();
            let b64_str = parsed["payload"]["chunk_data_b64"].as_str().unwrap_or_default();
            let bytes = STANDARD.decode(b64_str).unwrap_or_default();

            let ack = sctp_envelope(
                "chunk_ack",
                None,
                json!({
                    "chunk_id": cid,
                    "chunk_index": idx,
                    "total_chunks": total,
                    "checksum": csum,
                }),
            );
            let _ = dc.send_text(&ack.to_string()).await;

            let entry = pending_chunks.entry(cid.clone()).or_insert_with(|| (total, csum.clone(), BTreeMap::new()));
            entry.2.insert(idx, bytes);
            if entry.2.len() < entry.0 {
                continue;
            }
            let (tot, expected_sum, map) = pending_chunks.remove(&cid).unwrap();
            let mut full = Vec::new();
            for i in 0..tot {
                full.extend_from_slice(&map[&i]);
            }
            assert_eq!(hex_sha256(&full), expected_sum);
            serde_json::from_slice::<Value>(&full).unwrap()
        } else if mtype == "chunk_ack" || mtype == "http_body_ack" {
            continue;
        } else {
            parsed
        };

        let inner_type = assembled["header"]["message_type"].as_str().unwrap_or_default();
        let payload = &assembled["payload"];
        match inner_type {
            "ping" => {
                let mid = assembled["header"]["message_id"].as_str().unwrap_or_default();
                let pong = sctp_envelope("pong", None, json!({"ping_id": mid, "nonce": payload["nonce"]}));
                send_mock_sctp_json(&dc, &pong).await;
            }
            "voice_call_control" => {
                let event = payload["event"].as_str().unwrap_or_default();
                if event.starts_with("pap_") {
                    state.pap_messages.lock().unwrap().push(payload.clone());
                }
                let reply = match event {
                    "pap_offline_bind" => {
                        json!({"event": "pap_offline_bound", "agent_invoke": true, "shared_agents": [{"agent_name":"page_agent"},{"agent_name":"notes_agent"},{"agent_name":"admin_agent"},{"agent_name":"connect_local_model"},{"agent_name":"custom_helper"}]})
                    }
                    "pap_agent_invoke" => json!({
                        "event": "pap_agent_result",
                        "request_id": payload["request_id"],
                        "status_code": 200,
                        "body": {"text": format!("Ran: {} Bearer tok_synthetic_1", payload["prompt"].as_str().unwrap_or_default())},
                    }),
                    _ => continue,
                };
                send_mock_sctp_json(&dc, &sctp_envelope("voice_call_control", None, reply)).await;
            }
            "chat" => {
                let msg_text = payload["message"].as_str().unwrap_or_default().to_string();
                state.received_chats.lock().unwrap().push(msg_text.clone());
                if msg_text.starts_with("LARGE_CLIENT_MSG:") {
                    let big_reply = format!("LARGE_SERVER_REPLY:{}", "S".repeat(28 * 1024));
                    let reply = sctp_envelope(
                        "chat",
                        None,
                        json!({
                            "message": big_reply,
                            "agent_name": "Synthetic AutoYou Lab",
                        }),
                    );
                    send_mock_sctp_json(&dc, &reply).await;
                }
            }
            "http_request" => {
                let req_id = payload["request_id"]
                    .as_str()
                    .or_else(|| assembled["header"]["message_id"].as_str())
                    .unwrap_or_default()
                    .to_string();
                let url = payload["url"].as_str().unwrap_or_default();
                let body_bytes = if let Some(b_str) = payload["body"].as_str() {
                    if payload["compressed"].as_bool() == Some(true) {
                        let gz = STANDARD.decode(b_str).unwrap();
                        let mut out = Vec::new();
                        use std::io::Read as _;
                        flate2::read::GzDecoder::new(&gz[..]).read_to_end(&mut out).unwrap();
                        out
                    } else if payload["body_base64"].as_bool() == Some(true) {
                        STANDARD.decode(b_str).unwrap()
                    } else {
                        b_str.as_bytes().to_vec()
                    }
                } else {
                    Vec::new()
                };

                if let Some(op) = url.strip_prefix("/_autoyou/chat-files/v1/") {
                    let rpc: Value = if body_bytes.is_empty() { json!({}) } else { serde_json::from_slice(&body_bytes).unwrap() };
                    let reply_json = match op {
                        "limits" => json!({"max_bytes": 100 * 1024 * 1024, "chunk_bytes": 262_144}),
                        "begin" => {
                            let fid = rpc["id"].as_str().unwrap().to_string();
                            let sz = rpc["size"].as_u64().unwrap() as usize;
                            state.uploaded_files.lock().unwrap().insert(fid, vec![0u8; sz]);
                            json!({"accepted": true})
                        }
                        "append" => {
                            let fid = rpc["id"].as_str().unwrap();
                            let off = rpc["offset"].as_u64().unwrap() as usize;
                            let chunk = STANDARD.decode(rpc["data"].as_str().unwrap()).unwrap();
                            if let Some(buf) = state.uploaded_files.lock().unwrap().get_mut(fid) {
                                buf[off..off + chunk.len()].copy_from_slice(&chunk);
                            }
                            json!({"offset": off + chunk.len()})
                        }
                        "finish" => {
                            let fid = rpc["id"].as_str().unwrap().to_string();
                            let expected = rpc["sha256"].as_str().unwrap().to_string();
                            let actual = {
                                let map = state.uploaded_files.lock().unwrap();
                                hex_sha256(&map[&fid])
                            };
                            assert_eq!(actual, expected, "uploaded file SHA-256 mismatch on mock server");
                            state.verified_uploads.lock().unwrap().insert(fid, actual);

                            // Also send a server -> client attachment back to verify bidirectional chat-files!
                            let srv_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string();
                            let srv_tok = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string();
                            let srv_bytes = format!("AutoYou-Server processed upload ({})", "OK-".repeat(8192)).into_bytes();
                            let srv_len = srv_bytes.len();
                            let srv_hash = hex_sha256(&srv_bytes);
                            state.server_files.lock().unwrap().insert(srv_id.clone(), (srv_tok.clone(), srv_bytes));
                            let dc_clone = dc.clone();
                            tokio::spawn(async move {
                                tokio::time::sleep(Duration::from_millis(80)).await;
                                let push_att = sctp_envelope(
                                    "chat",
                                    None,
                                    json!({
                                        "message": "Processed report attached",
                                        "agent_name": "Synthetic AutoYou Lab",
                                        "context": [{
                                            "type": "attachments",
                                            "attachments": [{
                                                "filename": "server_summary.txt",
                                                "mimetype": "text/plain",
                                                "size_bytes": srv_len, "sha256":srv_hash,
                                                "file_ref": { "id": srv_id, "token": srv_tok }
                                            }]
                                        }]
                                    }),
                                );
                                send_mock_sctp_json(&dc_clone, &push_att).await;
                            });
                            json!({"complete": true, "sha256": expected})
                        }
                        "read" => {
                            let fid = rpc["id"].as_str().unwrap();
                            let tok = rpc["token"].as_str().unwrap();
                            let off = rpc["offset"].as_u64().unwrap_or(0) as usize;
                            let (expected_tok, data) = state.server_files.lock().unwrap().get(fid).cloned().unwrap();
                            assert_eq!(tok, expected_tok);
                            let end = (off + 16 * 1024).min(data.len());
                            let slice = &data[off..end];
                            json!({
                                "data": STANDARD.encode(slice),
                                "offset": off,
                                "end": end >= data.len()
                            })
                        }
                        _ => json!({"ok": true}),
                    };
                    let resp_bytes = serde_json::to_vec(&reply_json).unwrap();
                    let resp = sctp_envelope(
                        "http_response",
                        Some(&req_id),
                        json!({
                            "request_id": req_id,
                            "status_code": 200,
                            "headers": {"content-type": "application/json"},
                            "body": STANDARD.encode(resp_bytes),
                            "body_base64": true,
                        }),
                    );
                    send_mock_sctp_json(&dc, &resp).await;
                } else if url == "/workspace/hello" {
                    let body = br#"{"workspace":"ready","via":"sctp-proxy"}"#;
                    let resp = sctp_envelope(
                        "http_response",
                        Some(&req_id),
                        json!({
                            "request_id": req_id,
                            "status_code": 200,
                            "headers": {"content-type": "application/json", "x-sctp-hop": "verified"},
                            "body": STANDARD.encode(body),
                            "body_base64": true,
                        }),
                    );
                    send_mock_sctp_json(&dc, &resp).await;
                } else if url == "/workspace/redirect" {
                    let resp = sctp_envelope(
                        "http_response",
                        Some(&req_id),
                        json!({
                            "request_id": req_id,
                            "status_code": 302,
                            "headers": {"location": "http://127.0.0.1:8067/agent/page/#item-42"},
                            "body": "",
                        }),
                    );
                    send_mock_sctp_json(&dc, &resp).await;
                } else if url == "/workspace/ws" {
                    let up = sctp_envelope(
                        "http_ws_upgrade",
                        Some(&req_id),
                        json!({"request_id": req_id, "status": "connected", "url": url}),
                    );
                    send_mock_sctp_json(&dc, &up).await;
                } else if url == "/workspace/binary-stream" {
                    let open = sctp_envelope(
                        "http_stream_open",
                        Some(&req_id),
                        json!({
                            "request_id": req_id,
                            "status_code": 200,
                            "headers": {"content-type": "application/octet-stream", "X-AutoYou-Binary-HTTP":"1"},
                        }),
                    );
                    send_mock_sctp_json(&dc, &open).await;
                    let part1 = vec![0xA5u8; 8_192];
                    let part2 = vec![0x5Au8; 8_192];
                    dc.send_binary(&encode_ayb1_response_frame(&req_id, 1, &part1)).await.unwrap();
                    dc.send_binary(&encode_ayb1_response_frame(&req_id, 2, &part2)).await.unwrap();
                    dc.send_binary(&encode_ayb1_response_frame(&req_id, 3, &part1)).await.unwrap();
                    dc.send_binary(&encode_ayb1_response_frame(&req_id, 4, &part2)).await.unwrap();
                    let end = sctp_envelope("http_stream_end", Some(&req_id), json!({"request_id": req_id}));
                    send_mock_sctp_json(&dc, &end).await;
                }
            }
            "http_ws_data" => {
                let req_id = payload["request_id"].as_str().unwrap_or_default().to_string();
                let text = payload["data"].as_str().unwrap_or_default();
                let echo = sctp_envelope(
                    "http_ws_data",
                    None,
                    json!({
                        "request_id": req_id,
                        "opcode": "text",
                        "binary": false,
                        "data": format!("ECHO:{text}"),
                    }),
                );
                send_mock_sctp_json(&dc, &echo).await;
            }
            _ => {}
        }
    }
}

async fn start_mock_autoyou_server(otp: &str, password: &str) -> (SocketAddr, Arc<MockServerState>) {
    let expected_auth_hash = hex_sha256(format!("{otp}:{password}").as_bytes());
    let state = Arc::new(MockServerState {
        expected_auth_hash,
        received_chats: Mutex::new(Vec::new()),
        uploaded_files: Mutex::new(HashMap::new()),
        verified_uploads: Mutex::new(HashMap::new()),
        server_files: Mutex::new(HashMap::new()),
        pap_messages: Mutex::new(Vec::new()),
        peers: Mutex::new(Vec::new()),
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
                        let method = req.method().clone();
                        let body = req.into_body().collect().await.unwrap().to_bytes();

                        let reply = if method == Method::POST && path == "/auth" {
                            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                            if v["hash"].as_str() == Some(st.expected_auth_hash.as_str()) {
                                (
                                    StatusCode::OK,
                                    json!({
                                        "success": true,
                                        "session_id": "syn-session-1",
                                        "server_name": "Synthetic AutoYou Lab",
                                        "server_id": "syn-lab-01",
                                        "iceServers": []
                                    }),
                                )
                            } else {
                                (StatusCode::UNAUTHORIZED, json!({"success": false, "error": "Invalid credentials"}))
                            }
                        } else if method == Method::POST && path == "/signal/syn-session-1" {
                            let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                            if v["type"].as_str() == Some("offer") {
                                let offer_sdp = v["sdp"].as_str().unwrap().to_string();
                                let (peer, ans_sdp) =
                                    RtcPeer::accept_offer(&RtcPeerConfig::loopback(), &offer_sdp).await.unwrap();
                                let peer = Arc::new(peer);
                                st.peers.lock().unwrap().push(peer.clone());
                                let st_dc = st.clone();
                                tokio::spawn(async move {
                                    if let Some(dc) = peer.next_incoming_channel().await {
                                        assert_eq!(peer.dtls_version(), Some(DtlsNegotiated::Dtls13));
                                        assert_eq!(peer.dtls_key_exchange(), Some(DtlsKeyExchange::X25519MlKem768));
                                        run_mock_datachannel(dc, st_dc).await;
                                    }
                                });
                                (StatusCode::OK, json!({"type": "answer", "sdp": ans_sdp}))
                            } else {
                                (StatusCode::OK, json!({"accepted": true}))
                            }
                        } else if method == Method::GET && path == "/signal/syn-session-1" {
                            (StatusCode::OK, json!({"messages": []}))
                        } else {
                            (StatusCode::NOT_FOUND, json!({"error": "not found"}))
                        };

                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(reply.0)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from(reply.1.to_string())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(sock), svc).await;
            });
        }
    });

    (addr, state)
}

#[tokio::test]
async fn stopping_a_saved_server_request_prevents_late_registration() {
    let dir = test_root("stop-server");
    let client = start_engine(&dir, "Synthetic Client").await;
    let password = "synthetic-server-password";
    let code = "123456";
    let (addr, server) = start_mock_autoyou_server(code, password).await;
    let join = json!({"link":format!("http://{addr}"), "password":password, "code":code});
    let id = dispatch(&client, "join", &join).await.unwrap()["conversation"].clone();
    let request = json!({"id":id, "password":password, "code":code});
    let device = json!({"id":id});

    for action in ["disconnect", "leave"] {
        dispatch(&client, "disconnect", &device).await.unwrap();
        let retry = dispatch(&client, "reconnect", &request);
        tokio::pin!(retry);
        tokio::select! {
            biased;
            _ = &mut retry => panic!("the server has not answered yet"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(client.state()["spaces"][0]["status"], "connecting");
        dispatch(&client, action, &device).await.unwrap();
        let error = tokio::time::timeout(Duration::from_secs(1), &mut retry).await.unwrap().unwrap_err();
        assert_eq!(error.code, "cancelled");
        if action == "disconnect" {
            assert_eq!(client.state()["spaces"][0]["status"], "paused");
            let resumed = dispatch(&client, "reconnect", &request).await.unwrap();
            assert_eq!(resumed["conversation"], id);
            assert_eq!(client.state()["spaces"][0]["status"], "online");
        }
    }
    assert!(client.state()["spaces"].as_array().unwrap().is_empty());
    client.node.shutdown().await;
    for peer in std::mem::take(&mut *server.peers.lock().unwrap()) {
        peer.close();
    }
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn autoyou_server_encrypted_otp_sctp_chat_proxy_and_bidirectional_files() {
    let (client_dir, files_dir) = (test_root("srv-client"), test_root("srv-files"));
    let otp = "842910";
    let password = "synthetic-server-passphrase-2026";
    let (srv_addr, srv_state) = start_mock_autoyou_server(otp, password).await;
    let srv_url = format!("http://{srv_addr}");
    let encrypted_otp = build_encrypted_otp_envelope(&srv_url, otp, password);

    let client = start_engine(&client_dir, "MacClient").await;

    // 1. Preview recognizes encrypted AutoYou-Server `/otp` envelope and asks for password.
    let preview = dispatch(&client, "preview", &json!({"link": encrypted_otp})).await.unwrap();
    assert_eq!(preview["kind"], "autoyou-server-sctp");
    assert_eq!(preview["needs_password"], true);

    let missing_pw = dispatch(&client, "join", &json!({"link": encrypted_otp})).await.unwrap_err();
    assert_eq!(missing_pw.code, "password_required");

    let wrong_pw =
        dispatch(&client, "join", &json!({"link": encrypted_otp, "password": "wrong-synthetic-passphrase"})).await.unwrap_err();
    assert_eq!(wrong_pw.code, "denied");

    // 2. Join with encrypted `/otp` + synthetic password negotiates WebRTC SCTP `"chat"` DataChannel!
    let joined = dispatch(&client, "join", &json!({"link": encrypted_otp, "password": password})).await.unwrap();
    let server_conv = joined["conversation"].as_str().unwrap().to_string();
    assert_eq!(server_conv, "server:syn-lab-01");
    assert!(
        client.state()["spaces"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["id"] == server_conv && s["is_autoyou_server"] == true && s["status"] == "online")
    );

    // An AutoYou server has no handler for Connect's call signalling, so a call is
    // refused before anything is sent instead of ringing forever.
    let server_session = client.state()["spaces"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"] == server_conv)
        .and_then(|s| s["session"].as_u64())
        .expect("server conversation carries its session");
    let refused = dispatch(
        &client,
        "call",
        &json!({"session": server_session, "event": {"event": "call_state", "call_id": "6f9d4c52-7a2e-4d8b-9f1a-3c5e7b9d1f20", "state": "invite", "audio": true, "video": false}}),
    )
    .await
    .unwrap_err();
    assert!(refused.message.contains("voice message"), "{}", refused.message);

    // 3. Multi-chunk SCTP `chunk` + `chunk_ack` sliding-window chat in both directions!
    let big_client_msg = format!("LARGE_CLIENT_MSG:{}", "C".repeat(34 * 1024));
    client.chat(&server_conv, &big_client_msg).await.unwrap();

    until("mock AutoYou-Server receives multi-chunk chat", || {
        srv_state.received_chats.lock().unwrap().iter().any(|m| m == &big_client_msg)
    })
    .await;
    until("AutoYou-Connect reassembles 28 KB server multi-chunk reply", || {
        client
            .messages(&server_conv)
            .as_array()
            .is_some_and(|list| list.iter().any(|m| m["text"].as_str().is_some_and(|t| t.starts_with("LARGE_SERVER_REPLY:"))))
    })
    .await;

    // 4. Secure local HTTP-via-SCTP remote web proxy (`open-app` -> `web-workspace`) + `AYB1` binary streaming!
    let opened = dispatch(&client, "open-app", &json!({"conversation": server_conv, "app": "web-workspace"})).await.unwrap();
    let entry_url = opened["url"].as_str().unwrap().to_string();
    let proxy_token = entry_url.split("autoyou_token=").nth(1).unwrap().to_string();
    let host_port = entry_url.strip_prefix("http://").unwrap().split('/').next().unwrap();
    assert!(host_port.contains(".localhost:"));
    let proxy_addr = SocketAddr::from(([127, 0, 0, 1], host_port.rsplit_once(':').unwrap().1.parse::<u16>().unwrap()));

    // Unauthenticated API access is strictly rejected with 401 JSON; browser HTML gets unlock form.
    let (unauth_status, unauth_hdrs, _) = raw_http(proxy_addr, Method::GET, "/workspace/hello", &[], Bytes::new()).await;
    assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);
    assert_eq!(unauth_hdrs.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()), Some("application/json"));

    let (html_status, html_hdrs, html_body) =
        raw_http(proxy_addr, Method::GET, "/workspace/hello", &[("accept", "text/html")], Bytes::new()).await;
    assert_eq!(html_status, StatusCode::UNAUTHORIZED);
    assert!(html_hdrs.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|ct| ct.contains("text/html")));
    assert!(String::from_utf8_lossy(&html_body).contains("Access key"));

    // Non-loopback Host header (DNS rebinding attempt) is rejected with 421 Misdirected Request.
    {
        let mut s = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        s.write_all(b"GET /proxy/health HTTP/1.1\r\nHost: evil.example:8067\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut resp_buf = Vec::new();
        s.read_to_end(&mut resp_buf).await.unwrap();
        assert!(String::from_utf8_lossy(&resp_buf).starts_with("HTTP/1.1 421 "));
    }

    // `?autoyou_token=` exchanges for an HttpOnly session cookie with 303 redirect.
    let entry_pq = format!("/?autoyou_token={proxy_token}");
    let (cookie_status, cookie_hdrs, _) = raw_http(proxy_addr, Method::GET, &entry_pq, &[], Bytes::new()).await;
    assert_eq!(cookie_status, StatusCode::SEE_OTHER);
    let set_cookie = cookie_hdrs.get(header::SET_COOKIE).unwrap().to_str().unwrap().to_string();
    assert!(set_cookie.contains("HttpOnly"));
    let cookie_kv = set_cookie.split(';').next().unwrap().to_string();

    // Proxied JSON request over SCTP using the session cookie!
    let (ok_status, ok_hdrs, ok_body) =
        raw_http(proxy_addr, Method::GET, "/workspace/hello", &[("cookie", &cookie_kv)], Bytes::new()).await;
    assert_eq!(ok_status, StatusCode::OK);
    assert_eq!(ok_hdrs.get("x-sctp-hop").and_then(|v| v.to_str().ok()), Some("verified"));
    let ok_json: Value = serde_json::from_slice(&ok_body).unwrap();
    assert_eq!(ok_json["via"], "sctp-proxy");

    // Redirect to server loopback origin is rewritten onto the proxy host preserving `#fragment`.
    let (redir_status, redir_hdrs, _) =
        raw_http(proxy_addr, Method::GET, "/workspace/redirect", &[("cookie", &cookie_kv)], Bytes::new()).await;
    assert_eq!(redir_status, StatusCode::FOUND);
    assert_eq!(
        redir_hdrs.get(header::LOCATION).and_then(|v| v.to_str().ok()),
        Some(format!("http://{proxy_addr}/agent/page/#item-42").as_str())
    );

    // Real RFC 6455 WebSocket upgrade over the localhost remote proxy -> DTLS 1.3 SCTP!
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut ws = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let handshake = format!(
            "GET /workspace/ws HTTP/1.1\r\nHost: {proxy_addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {cookie_kv}\r\n\r\n"
        );
        ws.write_all(handshake.as_bytes()).await.unwrap();
        let mut hdr_buf = Vec::new();
        let mut byte = [0u8; 1];
        while !hdr_buf.ends_with(b"\r\n\r\n") {
            ws.read_exact(&mut byte).await.unwrap();
            hdr_buf.push(byte[0]);
        }
        let hdr_str = String::from_utf8_lossy(&hdr_buf);
        assert!(hdr_str.starts_with("HTTP/1.1 101 "), "expected 101, got: {hdr_str}");
        assert!(
            hdr_str.to_ascii_lowercase().contains("sec-websocket-accept: s3pplmbitsa")
                || hdr_str.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
        );

        // Send a masked client text frame: "hello-ws"
        let msg = b"hello-ws";
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut frame = vec![0x81u8, 0x80 | (msg.len() as u8)];
        frame.extend_from_slice(&mask);
        for (i, b) in msg.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        ws.write_all(&frame).await.unwrap();

        // Read unmasked server echo frame: "ECHO:hello-ws"
        let mut fhdr = [0u8; 2];
        ws.read_exact(&mut fhdr).await.unwrap();
        assert_eq!(fhdr[0], 0x81);
        let len = (fhdr[1] & 0x7F) as usize;
        let mut body = vec![0u8; len];
        ws.read_exact(&mut body).await.unwrap();
        assert_eq!(&body, b"ECHO:hello-ws");
    }

    // Proxied `AYB1` binary HTTP streaming over SCTP using `x-autoyou-proxy-token`!
    let (bin_status, _, bin_body) =
        raw_http(proxy_addr, Method::GET, "/workspace/binary-stream", &[("x-autoyou-proxy-token", &proxy_token)], Bytes::new())
            .await;
    assert_eq!(bin_status, StatusCode::OK);
    assert_eq!(bin_body.len(), 32_768);
    assert!(bin_body[..8_192].iter().all(|&b| b == 0xA5));
    assert!(bin_body[8_192..16_384].iter().all(|&b| b == 0x5A));
    assert!(bin_body[16_384..24_576].iter().all(|&b| b == 0xA5));
    assert!(bin_body[24_576..].iter().all(|&b| b == 0x5A));

    // 5. Bidirectional `/_autoyou/chat-files/v1` file transfer (600 KiB 4x pipelined upload + automatic server attachment pull)!
    let mut pdf_bytes = vec![0u8; 600 * 1024];
    for (i, b) in pdf_bytes.iter_mut().enumerate() {
        *b = ((i * 53 + 11) & 0xff) as u8;
    }
    let pdf_sha = hex_sha256(&pdf_bytes);
    let pdf_path = files_dir.join("report.pdf");
    std::fs::write(&pdf_path, &pdf_bytes).unwrap();

    let sent = dispatch(
        &client,
        "send-file",
        &json!({
            "conversation": server_conv,
            "path": pdf_path.to_string_lossy(),
            "filename": "report.pdf",
            "mime": "application/pdf",
            "caption": "Quarterly synthetic report"
        }),
    )
    .await
    .unwrap();
    assert_eq!(sent["status"], "completed");
    assert_eq!(sent["verified"], true);
    assert_eq!(srv_state.verified_uploads.lock().unwrap().values().next().map(String::as_str), Some(pdf_sha.as_str()));

    // Wait for the server's pushed attachment (`server_summary.txt`) to be pulled & verified automatically!
    let expected_srv_sha = {
        let map = srv_state.server_files.lock().unwrap();
        hex_sha256(&map["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"].1)
    };
    until("AutoYou-Connect pulls and verifies server_summary.txt from AutoYou-Server", || {
        find_completed_transfer(&client, "server_summary.txt", &expected_srv_sha).is_some()
    })
    .await;

    dispatch(&client, "leave", &json!({"id": server_conv})).await.unwrap();
    client.node.shutdown().await;
    let peers: Vec<Arc<RtcPeer>> = std::mem::take(&mut *srv_state.peers.lock().unwrap());
    for pc in peers {
        pc.close();
    }
    for dir in [client_dir, files_dir] {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// A paired device asks, Connect checks and asks its owner, and the connected AutoYou server runs the agent.
#[tokio::test(flavor = "multi_thread")]
async fn shared_agents_run_on_the_connected_server_and_each_approval_runs_once() {
    let (host_dir, guest_dir) = (test_root("pap-host"), test_root("pap-guest"));
    let (otp, password) = ("842911", "synthetic-server-passphrase-2026");
    let (srv_addr, server) = start_mock_autoyou_server(otp, password).await;
    let host = start_engine(&host_dir, "Synthetic Host").await;
    let guest = start_engine(&guest_dir, "Synthetic Guest").await;
    let link = build_encrypted_otp_envelope(&format!("http://{srv_addr}"), otp, password);
    dispatch(&host, "join", &json!({"link": link, "password": password})).await.unwrap();

    until("discover only live shareable agents", || host.pap.sharing_matrix().len() == 3).await;
    assert!(host.pap.sharing_matrix().iter().any(|a| a["agent_name"] == "custom_helper" && a["access_mode"] == "ask_every_call"));
    for agent in ["page_agent", "notes_agent"] {
        dispatch(&host, "pap-set-agent-share", &json!({"agent_name": agent, "enabled": true})).await.unwrap();
    }
    let invite = dispatch(&host, "pap-invite", &json!({"allowed_agents": ["page_agent", "notes_agent"]})).await.unwrap();
    let paired = dispatch(&guest, "pap-redeem-ticket", &json!({"ticket": invite["ticket"]})).await.unwrap();
    let host_id = paired["conversation"].as_str().unwrap().to_string();
    until("the server accepts this device for agent sharing", || {
        server.pap_messages.lock().unwrap().iter().any(|m| m["event"] == "pap_offline_bind")
    })
    .await;

    let ask = async |agent: &str, prompt: &str, approval: Option<&str>| {
        let request = json!({"peer_id": host_id, "agent_name": agent, "prompt": prompt, "approval_id": approval});
        dispatch(&guest, "pap-peer-invoke", &request).await.unwrap()
    };
    let runs = || -> Vec<Value> {
        server.pap_messages.lock().unwrap().iter().filter(|m| m["event"] == "pap_agent_invoke").cloned().collect()
    };

    // A read runs at once. The reply is the agent's, without secrets.
    let read = ask("page_agent", "Summarize\u{202e} this", None).await;
    assert_eq!(read["status_code"], 200, "{read}");
    assert_eq!(read["body"]["text"], "Ran: Summarize  this [REDACTED]");
    let sent = runs().remove(0);
    assert_eq!(sent["agent_name"], "page_agent");
    let owner_label = host
        .node
        .host()
        .peers()
        .into_iter()
        .find(|(id, _)| *id == guest.node.endpoint_id())
        .and_then(|(_, peer)| peer.name)
        .unwrap();
    assert!(owner_label.starts_with("Guest "));
    assert_eq!(sent["on_behalf_of"], owner_label);
    assert_eq!(sent["on_behalf_of_id"], guest.node.endpoint_id());

    // A write waits for the owner, who sees all of it. Asking again adds no second card.
    // An unfamiliar language still needs approval on a write-capable agent.
    let long = format!("整理我的笔记 {}", "synthetic ".repeat(60));
    let asked = ask("notes_agent", &long, None).await;
    assert_eq!(asked["body"]["error"], "approval_required", "{asked}");
    let id = asked["body"]["operation"]["operation_id"].as_str().unwrap().to_string();
    assert_eq!(ask("notes_agent", &long, None).await["body"]["operation"]["operation_id"], id.as_str());
    assert_eq!(ask("notes_agent", &long, Some(&id)).await["body"]["error"], "approval_required");
    let cards = dispatch(&host, "pap-approvals", &json!({})).await.unwrap()["approvals"].clone();
    assert_eq!(cards.as_array().unwrap().len(), 1);
    assert_eq!(cards[0]["terms"]["request"], long.trim());
    assert_eq!(runs().len(), 1);

    // The approval is for that text only, and for one run.
    let decide = async |id: &str, decision: &str| {
        dispatch(&host, "pap-decide-approval", &json!({"approval_id": id, "decision": decision})).await
    };
    decide(&id, "approved").await.unwrap();
    assert_eq!(ask("notes_agent", "Delete every note", Some(&id)).await["body"]["error"], "approval_required");
    let (one, two) = tokio::join!(ask("notes_agent", &long, Some(&id)), ask("notes_agent", &long, Some(&id)));
    let mut statuses = [one["status_code"].as_u64().unwrap(), two["status_code"].as_u64().unwrap()];
    statuses.sort();
    assert_eq!(statuses, [200, 409], "{one} {two}");
    assert_eq!(runs().len(), 2);
    assert!(decide(&id, "approved").await.is_err(), "an approval must not be renewed");

    // Declining is final, and one device cannot bury the owner in requests.
    let other = ask("notes_agent", "Delete every note", None).await;
    let other = other["body"]["operation"]["operation_id"].as_str().unwrap().to_string();
    decide(&other, "declined").await.unwrap();
    assert_eq!(ask("notes_agent", "Delete every note", Some(&other)).await["body"]["error"], "approval_declined");
    for n in 0..5 {
        assert_eq!(ask("notes_agent", &format!("Add item {n}"), None).await["body"]["error"], "approval_required");
    }
    assert_eq!(ask("notes_agent", "Add item 6", None).await["body"]["error"], "too_many_pending_approvals");
    assert_eq!(ask("notes_agent", &"a".repeat(4001), None).await["body"]["error"], "prompt_too_long");
    assert_eq!(runs().len(), 2);

    for e in [&host, &guest] {
        e.node.shutdown().await;
    }
    for d in [host_dir, guest_dir] {
        let _ = std::fs::remove_dir_all(d);
    }
}
