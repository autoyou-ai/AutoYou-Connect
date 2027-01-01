// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared AutoPair engine used by Auto Pair (copy-paste), Local Pair (LAN HTTP),
//! Telegram Link (Bot-to-Bot), Cloud Pair (SSE relay), and Bluetooth Pair (BLE GATT).
//!
//! Handles both Client and Host (Server) roles over pure-Rust DTLS 1.3 WebRTC
//! (`autoyou_connect_webrtc::RtcPeer`), supporting:
//! - Tier A (`cpace1-hello:` -> `cpace1-hello-answer:` -> `cpace1:` offer/answer/candidates)
//! - Tier B (`pake1:` single round-trip -> `pake1-answer:`, emitting v2 sealed TOTP)
//! - Normal mode (plaintext / `z:` compressed JSON, allowed for loopback/local-trust or manual paste)
//! - Secure & Secure Professional (password + online rate-limited TOTP with replay prevention)

use crate::cpace::{
    CPaceClientHandshake, CPaceSessionKey, build_cpace_hello, build_cpace_hello_answer, complete_cpace_handshake,
    decrypt_cpace_message, encrypt_cpace_message, is_cpace_hello, is_cpace_hello_answer, is_cpace_message, parse_cpace_hello,
};
use crate::pake::{
    PakeClientSession, build_pake_request, decrypt_pake_request, decrypt_pake_response, encrypt_pake_response, is_pake_request,
    is_pake_response,
};
use autoyou_connect_auth::totp::{TotpSecret, unix_seconds};
use autoyou_connect_webrtc::{DataChannelSpec, DtlsPolicy, IceServerSpec, RtcChannel, RtcPeer, RtcPeerConfig};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

pub const AUTOPAIR_HELLO_PREFIX: &str = "/autopair_hello\n";
pub const AUTOPAIR_HELLO_ANSWER_PREFIX: &str = "/autopair_hello_answer\n";
pub const AUTOPAIR_PREFIX: &str = "/autopair\n";
pub const AUTOPAIR_ANSWER_PREFIX: &str = "/autopair_answer\n";
pub const AUTOPAIR_CANDIDATES_PREFIX: &str = "/autopair_candidates\n";
pub const CHAT_CHANNEL_LABEL: &str = "chat";
pub const MAX_DECOMPRESSED_BYTES: usize = 131_072;
const CPACE_SESSION_TTL: Duration = Duration::from_secs(300);
const MAX_CPACE_SESSIONS: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AutoPairSecurityMode {
    Normal,
    #[default]
    Secure,
    SecureProfessional,
}

impl AutoPairSecurityMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Secure => "secure",
            Self::SecureProfessional => "secure_professional",
        }
    }

    pub fn parse_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "normal" | "open" | "none" => Self::Normal,
            "secure_professional" | "professional" | "totp" | "password_totp" => Self::SecureProfessional,
            _ => Self::Secure,
        }
    }

    pub fn needs_password(&self) -> bool {
        !matches!(self, Self::Normal)
    }

    pub fn needs_totp(&self) -> bool {
        matches!(self, Self::SecureProfessional)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SecurityTier {
    /// Two-round-trip offline-attack-resistant CPace (`cpace1`). Default!
    #[default]
    TierA,
    /// Single-round-trip PBKDF2-600k + X25519 (`pake1` v2).
    TierB,
}

/// Emit the original Connect `z:` format. Readers also accept URL-safe client output.
pub fn compress_payload(json_text: &str) -> String {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    if encoder.write_all(json_text.as_bytes()).is_ok()
        && let Ok(compressed) = encoder.finish()
    {
        let candidate = format!("z:{}", STANDARD.encode(compressed));
        if candidate.len() < json_text.len() {
            return candidate;
        }
    }
    json_text.to_string()
}

/// Decompress `z:` payload with a strict 128 KiB output cap to prevent zip-bombs.
pub fn decompress_payload(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some(encoded) = trimmed.strip_prefix("z:") {
        // Mobile and desktop clients can send URL-safe unpadded Base64.
        // Select one strict decoder and retain the inflated size limit.
        let encoded = encoded.trim();
        if encoded.len() > 2 * MAX_DECOMPRESSED_BYTES {
            return Err("encoded pairing payload exceeds limit".into());
        }
        let encoding = match (encoded.contains(['-', '_']), encoded.ends_with('=')) {
            (true, true) => URL_SAFE,
            (true, false) => URL_SAFE_NO_PAD,
            (false, true) => STANDARD,
            (false, false) => STANDARD_NO_PAD,
        };
        let compressed = encoding.decode(encoded).map_err(|_| "invalid z: base64 payload".to_string())?;
        let mut decoder = ZlibDecoder::new(&compressed[..]);
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = decoder.read(&mut buf).map_err(|_| "corrupt zlib payload".to_string())?;
            if n == 0 {
                break;
            }
            if out.len() + n > MAX_DECOMPRESSED_BYTES {
                return Err("decompressed pairing payload exceeds 128 KiB limit".into());
            }
            out.extend_from_slice(&buf[..n]);
        }
        String::from_utf8(out).map_err(|_| "decompressed payload was not UTF-8".to_string())
    } else {
        if trimmed.len() > MAX_DECOMPRESSED_BYTES {
            return Err("pairing payload exceeds 128 KiB limit".into());
        }
        Ok(trimmed.to_string())
    }
}

#[test]
fn compressed_client_messages_accept_either_alphabet_with_or_without_padding() {
    // Python urlsafe_b64encode(zlib.compress(json, 9)).rstrip(b"=").
    let mobile = "z:eNqrViqpLEhVslLKT0tLLVLSUSpJLS4BcfMUSjIyixWS83MLSktSixSMDJRqAVn-DwM";
    assert_eq!(decompress_payload(mobile).unwrap(), r#"{"type":"offer","test":"on this computer 20"}"#);
    let text = "hello from a paired computer ".repeat(60);
    let packet = compress_payload(&text);
    let compressed = STANDARD.decode(packet.strip_prefix("z:").unwrap()).unwrap();
    for engine in [STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD] {
        let message = format!("z:{}", engine.encode(&compressed));
        assert_eq!(decompress_payload(&message).unwrap(), text);
    }
    assert!(decompress_payload("z:bad+_-").is_err());
    let big = compress_payload(&"x".repeat(MAX_DECOMPRESSED_BYTES + 1));
    assert!(decompress_payload(&big).is_err());
}

pub fn sha256_hex(input: &[u8]) -> String {
    let digest = Sha256::digest(input);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn strip_command_prefix<'a>(raw: &'a str, prefix: &str) -> &'a str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix(prefix) {
        return rest.trim();
    }
    let cmd = prefix.trim_end_matches('\n');
    if let Some(rest) = trimmed.strip_prefix(cmd) {
        return rest.trim();
    }
    trimmed
}

/// Strip `candidate:` / `a=` prefixes when serializing trickle candidates, or normalize back.
pub fn format_ice_servers_json(servers: &[IceServerSpec]) -> Value {
    let items: Vec<Value> =
        servers.iter().filter(|s| s.username.is_empty() && s.credential.is_empty()).map(|s| json!({"urls": s.urls})).collect();
    Value::Array(items)
}

const MAX_PEER_ICE_SERVERS: usize = 8;
const MAX_PEER_ICE_URLS: usize = 4;

pub fn parse_ice_servers_value(val: Option<&Value>) -> Vec<IceServerSpec> {
    let Some(arr) = val.and_then(Value::as_array) else { return Vec::new() };
    let mut out = Vec::new();
    for item in arr.iter().take(MAX_PEER_ICE_SERVERS) {
        if let Some(s) = item.as_str() {
            if autoyou_connect_webrtc::ice::is_public_ice_url(s) {
                out.push(IceServerSpec { urls: vec![s.to_string()], username: String::new(), credential: String::new() });
            }
        } else if let Some(obj) = item.as_object() {
            let urls: Vec<String> = match obj.get("urls") {
                Some(Value::String(s)) => vec![s.clone()],
                Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).map(str::to_string).collect(),
                _ => Vec::new(),
            }
            .into_iter()
            .filter(|u| autoyou_connect_webrtc::ice::is_public_ice_url(u))
            .take(MAX_PEER_ICE_URLS)
            .collect();
            if !urls.is_empty() {
                out.push(IceServerSpec {
                    urls,
                    username: obj.get("username").and_then(Value::as_str).unwrap_or_default().to_string(),
                    credential: obj.get("credential").and_then(Value::as_str).unwrap_or_default().to_string(),
                });
            }
        }
    }
    out
}

// ===========================================================================
// Client-side AutoPair
// ===========================================================================

/// Result of a completed client-side pairing exchange over pure-Rust DTLS 1.3 WebRTC.
pub struct AutoPairClientResult {
    pub peer: Arc<RtcPeer>,
    pub channel: RtcChannel,
    pub session_id: String,
    pub server_name: String,
    pub server_id: String,
    pub server_identity_key: Option<String>,
    pub pairing_mode: String,
    pub cpace_session: Option<CPaceSessionKey>,
}

/// Active client-side AutoPair state for two-step copy-paste or transport-driven pairing.
pub struct AutoPairClientPending {
    pub peer: Arc<RtcPeer>,
    pub cpace_session: Option<CPaceSessionKey>,
    pub pake_session: Option<PakeClientSession>,
}

impl AutoPairClientPending {
    /// Check the reply type before taking the pending exchange out of the UI.
    /// A protected offer must receive a reply using the same protocol.
    pub fn accepts_answer(&self, raw: &str) -> bool {
        let body = strip_command_prefix(raw, AUTOPAIR_ANSWER_PREFIX);
        if self.cpace_session.is_some() {
            is_cpace_message(body)
        } else if self.pake_session.is_some() {
            is_pake_response(body)
        } else {
            body.starts_with("z:") || body.starts_with('{')
        }
    }
}

pub struct AutoPairClient;

impl AutoPairClient {
    /// Step 1 (Tier A CPace): Build `/autopair_hello\ncpace1-hello:...` command.
    pub fn start_hello(
        password: &str,
        totp_code: Option<&str>,
        device_id: Option<&str>,
    ) -> Result<(String, CPaceClientHandshake), String> {
        let (env, hs) = build_cpace_hello(password, "autopair", totp_code, device_id).map_err(|e| e.to_string())?;
        Ok((format!("{AUTOPAIR_HELLO_PREFIX}{env}"), hs))
    }

    /// Step 2 (Tier A CPace): Complete CPace handshake from `/autopair_hello_answer\n...`
    /// and generate the DTLS 1.3 WebRTC SDP offer wrapped in `/autopair\ncpace1:...`.
    pub async fn finish_hello_and_build_offer(
        hello_answer_raw: &str,
        handshake: &CPaceClientHandshake,
        password: &str,
        rtc_cfg: &RtcPeerConfig,
    ) -> Result<(String, AutoPairClientPending), String> {
        let body = strip_command_prefix(hello_answer_raw, AUTOPAIR_HELLO_ANSWER_PREFIX);
        if !is_cpace_hello_answer(body) {
            return Err("expected cpace1-hello-answer envelope from host".into());
        }
        let session = complete_cpace_handshake(body, handshake).map_err(|e| e.to_string())?;
        let (peer, offer_sdp) = RtcPeer::create_offer(rtc_cfg, &[DataChannelSpec::reliable(CHAT_CHANNEL_LABEL)]).await?;
        let peer = Arc::new(peer);
        let offer_json = build_offer_json(password, &offer_sdp, &rtc_cfg.ice_servers);
        let compressed = compress_payload(&offer_json);
        let compressed = match handshake.offer_code.as_ref() {
            Some(code) => json!({"sealed_offer":compressed, "totp":code.as_str()}).to_string(),
            None => compressed,
        };
        let encrypted = encrypt_cpace_message(&compressed, &session).map_err(|e| e.to_string())?;
        let command = format!("{AUTOPAIR_PREFIX}{encrypted}");
        Ok((command, AutoPairClientPending { peer, cpace_session: Some(session), pake_session: None }))
    }

    /// Single-step offer builder (Tier B `pake1:` or `Normal` plaintext/`z:`).
    pub async fn build_direct_offer(
        security_mode: AutoPairSecurityMode,
        password: &str,
        totp_code: Option<&str>,
        rtc_cfg: &RtcPeerConfig,
    ) -> Result<(String, AutoPairClientPending), String> {
        let (peer, offer_sdp) = RtcPeer::create_offer(rtc_cfg, &[DataChannelSpec::reliable(CHAT_CHANNEL_LABEL)]).await?;
        let peer = Arc::new(peer);
        // A plain offer can be read on its way. Never put anything made from a password in it.
        let sealed_password = if security_mode.needs_password() { password } else { "" };
        let offer_json = build_offer_json(sealed_password, &offer_sdp, &rtc_cfg.ice_servers);
        let compressed = compress_payload(&offer_json);

        let (wire_body, pake_session) = if security_mode.needs_password() {
            if password.is_empty() {
                peer.close();
                return Err("password is required for Secure / Secure Professional pairing".into());
            }
            let (env, sess) = build_pake_request(&compressed, password, "autopair", totp_code).map_err(|e| e.to_string())?;
            (env, Some(sess))
        } else {
            (compressed, None)
        };

        let command = format!("{AUTOPAIR_PREFIX}{wire_body}");
        Ok((command, AutoPairClientPending { peer, cpace_session: None, pake_session }))
    }

    /// Finalize client-side pairing from `/autopair_answer\n...`, set remote answer SDP,
    /// and wait for the pure-Rust DTLS 1.3 `"chat"` SCTP DataChannel to open.
    pub async fn complete_answer(
        answer_raw: &str,
        pending: AutoPairClientPending,
        default_pairing_mode: &str,
        connect_timeout: Duration,
    ) -> Result<AutoPairClientResult, String> {
        if !pending.accepts_answer(answer_raw) {
            return Err("invalid autopair answer for this offer".into());
        }
        let body = strip_command_prefix(answer_raw, AUTOPAIR_ANSWER_PREFIX);
        let decrypted = if is_cpace_message(body) {
            let sess = pending
                .cpace_session
                .as_ref()
                .ok_or_else(|| "received cpace1 answer without active CPace session".to_string())?;
            decrypt_cpace_message(body, sess).map_err(|_| "incorrect password or tampered CPace answer".to_string())?
        } else if is_pake_response(body) {
            let sess =
                pending.pake_session.as_ref().ok_or_else(|| "received pake1-answer without active PAKE1 session".to_string())?;
            decrypt_pake_response(body, sess).map_err(|_| "incorrect password or tampered PAKE1 answer".to_string())?
        } else {
            body.to_string()
        };

        let plain = decompress_payload(&decrypted)?;
        let val: Value = serde_json::from_str(&plain).map_err(|e| format!("invalid autopair answer JSON: {e}"))?;
        let answer_sdp = val
            .get("answer")
            .and_then(|a| a.get("sdp"))
            .and_then(Value::as_str)
            .or_else(|| val.get("sdp").and_then(Value::as_str))
            .ok_or_else(|| "missing answer SDP in autopair answer".to_string())?;

        pending.peer.accept_answer(answer_sdp).await?;
        let channel = pending
            .peer
            .channel_by_label(CHAT_CHANNEL_LABEL)
            .await
            .ok_or_else(|| "missing chat channel on client peer".to_string())?;

        tokio::time::timeout(connect_timeout, channel.wait_open())
            .await
            .map_err(|_| "timed out waiting for DTLS 1.3 SCTP data channel".to_string())??;

        let session_id =
            val.get("session_id").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("autopair-session").to_string();
        let server_name =
            val.get("server_name").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or("AutoYou Host").to_string();
        let server_id = val
            .get("server_id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("host-{}", &sha256_hex(server_name.as_bytes())[..12]));
        let server_identity_key =
            val.get("server_identity_key").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
        let pairing_mode =
            val.get("pairing_mode").and_then(Value::as_str).filter(|s| !s.is_empty()).unwrap_or(default_pairing_mode).to_string();

        Ok(AutoPairClientResult {
            peer: pending.peer,
            channel,
            session_id,
            server_name,
            server_id,
            server_identity_key,
            pairing_mode,
            cpace_session: pending.cpace_session,
        })
    }
}

fn build_offer_json(password: &str, offer_sdp: &str, ice_servers: &[IceServerSpec]) -> String {
    let mut obj = serde_json::Map::new();
    if !password.is_empty() {
        obj.insert("hash".into(), json!(sha256_hex(password.as_bytes())));
    }
    obj.insert("offer".into(), json!({"type": "offer", "sdp": offer_sdp}));
    if !ice_servers.is_empty() {
        obj.insert("iceServers".into(), format_ice_servers_json(ice_servers));
    }
    Value::Object(obj).to_string()
}

#[test]
fn offers_only_advertise_public_helpers() {
    let servers = [
        IceServerSpec::turn("turn:private.example.org", "fixture-user", "fixture-pass"),
        IceServerSpec::stun("stun:example.org"),
    ];
    let offer = build_offer_json("", "demo", &servers);
    assert!(offer.contains("stun:example.org"));
    assert!(!offer.contains("fixture"));
    assert!(!offer.contains("private.example.org"));
}

#[tokio::test]
async fn a_plain_offer_never_contains_a_password_hash() {
    let config = RtcPeerConfig::loopback();
    let (command, pending) =
        AutoPairClient::build_direct_offer(AutoPairSecurityMode::Normal, "synthetic password", None, &config).await.unwrap();
    pending.peer.close();
    let offer = decompress_payload(strip_command_prefix(&command, AUTOPAIR_PREFIX)).unwrap();
    assert!(offer.contains("\"offer\""));
    assert!(!offer.contains("\"hash\"") && !offer.contains(&sha256_hex(b"synthetic password")));
}

// ===========================================================================
// Host (Server)-side AutoPair
// ===========================================================================

/// Live incoming WebRTC DTLS 1.3 SCTP session admitted by [`AutoPairHost`] or [`crate::peer_link::PeerLinkHost`].
pub struct IncomingPairedSession {
    pub session_id: String,
    pub sender_key: String,
    pub pairing_mode: String,
    pub peer: Arc<RtcPeer>,
    pub channel: RtcChannel,
    /// Optional Peer Link v3 `peer_welcome` payload to send once the `"chat"` DataChannel is admitted.
    pub peer_welcome: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct AutoPairHostConfig {
    pub server_name: String,
    pub server_id: String,
    pub server_identity_key: String,
    pub security_mode: AutoPairSecurityMode,
    pub password: Zeroizing<String>,
    pub totp_secret_base32: Option<Zeroizing<String>>,
    pub ice_servers: Vec<IceServerSpec>,
    pub ice_profile: Option<std::path::PathBuf>,
    pub dtls_policy: DtlsPolicy,
    pub loopback_only: bool,
}

impl Default for AutoPairHostConfig {
    fn default() -> Self {
        Self {
            server_name: "AutoYou Connect".into(),
            server_id: "connect-host".into(),
            server_identity_key: String::new(),
            security_mode: AutoPairSecurityMode::Secure,
            password: Zeroizing::new(String::new()),
            totp_secret_base32: None,
            ice_servers: Vec::new(),
            ice_profile: None,
            dtls_policy: DtlsPolicy::AutoPrefer13,
            loopback_only: false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AutoPairHostError {
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    #[error("rate limited")]
    RateLimited,
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("internal error: {0}")]
    Internal(String),
}

struct PendingCPace {
    session: CPaceSessionKey,
    created_at: Instant,
}

struct ActiveHostPeer {
    sender: String,
    candidate_key: Option<CPaceSessionKey>,
    peer: Arc<RtcPeer>,
    created_at: Instant,
}

type ProfileVerifier = Box<dyn Fn(&str) -> bool + Send + Sync>;

/// Host shared by Auto Pair, Local Pair, Telegram Link, Cloud Pair and Bluetooth Pair.
pub struct AutoPairHost {
    approvals: Mutex<HashMap<String, (String, tokio::sync::oneshot::Sender<bool>)>>,
    config: Mutex<AutoPairHostConfig>,
    cpace_sessions: Mutex<HashMap<String, PendingCPace>>,
    active_peers: Mutex<HashMap<String, ActiveHostPeer>>,
    last_totp_step: Mutex<Option<u64>>,
    profile_verifier: std::sync::OnceLock<ProfileVerifier>,
    attempts: Mutex<crate::telegram_link::SlidingWindowLimiter>,
    failed_totp_attempts: Mutex<HashMap<String, (u32, Instant)>>,
    incoming_tx: mpsc::Sender<IncomingPairedSession>,
}

impl AutoPairHost {
    pub fn new(config: AutoPairHostConfig) -> (Arc<Self>, mpsc::Receiver<IncomingPairedSession>) {
        let (tx, rx) = mpsc::channel(32);
        let host = Arc::new(Self {
            config: Mutex::new(config),
            approvals: Mutex::default(),
            cpace_sessions: Mutex::new(HashMap::new()),
            active_peers: Mutex::new(HashMap::new()),
            last_totp_step: Mutex::new(None),
            profile_verifier: std::sync::OnceLock::new(),
            attempts: Mutex::new(crate::telegram_link::SlidingWindowLimiter::new(20, Duration::from_secs(600))),
            failed_totp_attempts: Mutex::new(HashMap::new()),
            incoming_tx: tx,
        });
        (host, rx)
    }

    pub fn update_config(&self, f: impl FnOnce(&mut AutoPairHostConfig)) {
        let mut guard = self.config.lock().unwrap_or_else(|p| p.into_inner());
        let mode = guard.security_mode;
        let password = guard.password.clone();
        f(&mut guard);
        if mode != guard.security_mode || password != guard.password {
            self.cancel_local_requests();
            self.cpace_sessions.lock().unwrap_or_else(|p| p.into_inner()).clear();
        }
    }

    pub fn pending_local(&self) -> Vec<Value> {
        self.approvals
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
            .filter(|(_, (_, tx))| !tx.is_closed())
            .map(|(id, (address, _))| json!({"id":id,"address":address}))
            .collect()
    }

    pub fn decide_local(&self, id: &str, approved: bool) -> bool {
        self.approvals.lock().unwrap_or_else(|p| p.into_inner()).remove(id).is_some_and(|(_, tx)| tx.send(approved).is_ok())
    }
    pub fn cancel_local_requests(&self) {
        self.approvals.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
    async fn confirm_local(&self, sender: &str) -> Result<(), AutoPairHostError> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let id = uuid::Uuid::new_v4().simple().to_string();
        {
            let mut pending = self.approvals.lock().unwrap_or_else(|p| p.into_inner());
            pending.retain(|_, (_, tx)| !tx.is_closed());
            if pending.len() >= 8 {
                return Err(AutoPairHostError::RateLimited);
            }
            let addr = sender.strip_prefix("lan:").and_then(|s| s.split_once('|')).map_or("Local network", |(ip, _)| ip);
            pending.insert(id.clone(), (addr.to_owned(), tx));
        }
        let result = tokio::time::timeout(Duration::from_secs(60), rx).await;
        self.approvals.lock().unwrap_or_else(|p| p.into_inner()).remove(&id);
        if matches!(result, Ok(Ok(true))) {
            Ok(())
        } else {
            Err(AutoPairHostError::AuthFailed("The owner did not approve this connection.".into()))
        }
    }

    /// Use the host's persistent replay counter across every enrollment route.
    pub fn bind_authenticator(&self, verify: impl Fn(&str) -> bool + Send + Sync + 'static) {
        let _ = self.profile_verifier.set(Box::new(verify));
    }

    pub fn config_snapshot(&self) -> AutoPairHostConfig {
        self.config.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn incoming_sender(&self) -> mpsc::Sender<IncomingPairedSession> {
        self.incoming_tx.clone()
    }

    fn verify_totp(&self, sender_key: &str, code: Option<&str>, cfg: &AutoPairHostConfig) -> Result<(), AutoPairHostError> {
        if !cfg.security_mode.needs_totp() {
            return Ok(());
        }
        // Key lockout on the transport-authenticated sender prefix (before any client-chosen session suffix).
        let bucket_key = sender_key.split('|').next().unwrap_or(sender_key);
        // Per-sender brute-force backoff for online TOTP verification.
        {
            let attempts = self.failed_totp_attempts.lock().unwrap_or_else(|p| p.into_inner());
            if let Some((count, last)) = attempts.get(bucket_key)
                && *count >= 5
                && last.elapsed() < Duration::from_secs(60)
            {
                return Err(AutoPairHostError::RateLimited);
            }
        }
        let supplied = code.map(str::trim).unwrap_or_default();
        let accepted = if let Some(check) = self.profile_verifier.get() {
            check(supplied)
        } else {
            let secret_b32 = cfg
                .totp_secret_base32
                .as_ref()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| AutoPairHostError::AuthFailed("TOTP not configured on host".into()))?;
            let secret = TotpSecret::from_base32(secret_b32)
                .map_err(|_| AutoPairHostError::Internal("invalid host TOTP secret".into()))?;
            let mut last = self.last_totp_step.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(step) = secret.verify(supplied, unix_seconds(), *last) {
                *last = Some(step);
                true
            } else {
                false
            }
        };
        if accepted {
            self.failed_totp_attempts.lock().unwrap_or_else(|p| p.into_inner()).remove(bucket_key);
            Ok(())
        } else {
            let mut attempts = self.failed_totp_attempts.lock().unwrap_or_else(|p| p.into_inner());
            attempts.retain(|_, (_, last)| last.elapsed() < Duration::from_secs(60));
            if attempts.len() >= 1024 && !attempts.contains_key(bucket_key) {
                return Err(AutoPairHostError::RateLimited);
            }
            let entry = attempts.entry(bucket_key.to_string()).or_insert((0, Instant::now()));
            if entry.1.elapsed() >= Duration::from_secs(60) {
                *entry = (1, Instant::now());
            } else {
                entry.0 = entry.0.saturating_add(1);
                entry.1 = Instant::now();
            }
            Err(AutoPairHostError::AuthFailed("invalid or replayed authenticator code".into()))
        }
    }

    fn prune_sessions(&self) {
        let mut map = self.cpace_sessions.lock().unwrap_or_else(|p| p.into_inner());
        map.retain(|_, v| v.created_at.elapsed() < CPACE_SESSION_TTL);
        while map.len() > MAX_CPACE_SESSIONS {
            if let Some(oldest_k) = map.iter().min_by_key(|(_, v)| v.created_at).map(|(k, _)| k.clone()) {
                map.remove(&oldest_k);
            } else {
                break;
            }
        }
        let mut totp_attempts = self.failed_totp_attempts.lock().unwrap_or_else(|p| p.into_inner());
        totp_attempts.retain(|_, (_, last)| last.elapsed() < Duration::from_secs(60));
        drop(totp_attempts);
        let mut peers = self.active_peers.lock().unwrap_or_else(|p| p.into_inner());
        peers.retain(|_, v| !v.peer.is_closed() && v.created_at.elapsed() < Duration::from_secs(600));
    }

    /// Process one incoming AutoPair command (`/autopair_hello`, `/autopair`, or `/autopair_candidates`).
    /// `require_cpace_only` should be true for unauthenticated LAN Local Pair endpoints.
    pub async fn handle_command(
        self: &Arc<Self>,
        sender_key: &str,
        raw_command: &str,
        pairing_mode_label: &str,
        require_cpace_only: bool,
    ) -> Result<String, AutoPairHostError> {
        self.prune_sessions();
        let trimmed = raw_command.trim();

        if trimmed.starts_with("/autopair_hello") || is_cpace_hello(trimmed) {
            self.reserve_attempt()?;
            return self.handle_hello(sender_key, trimmed);
        }
        if trimmed.starts_with("/autopair_candidates") {
            return self.handle_candidates(sender_key, trimmed).await;
        }
        if trimmed.starts_with("/autopair")
            || is_cpace_message(trimmed)
            || is_pake_request(trimmed)
            || trimmed.starts_with("z:")
            || trimmed.starts_with('{')
        {
            if !is_cpace_message(strip_command_prefix(trimmed, AUTOPAIR_PREFIX)) {
                self.reserve_attempt()?;
            }
            return self.handle_offer(sender_key, trimmed, pairing_mode_label, require_cpace_only).await;
        }
        Err(AutoPairHostError::BadRequest("unsupported pairing command".into()))
    }

    fn reserve_attempt(&self) -> Result<(), AutoPairHostError> {
        if self.attempts.lock().unwrap_or_else(|p| p.into_inner()).allow("host") {
            Ok(())
        } else {
            Err(AutoPairHostError::RateLimited)
        }
    }

    fn handle_hello(&self, sender_key: &str, raw: &str) -> Result<String, AutoPairHostError> {
        let cfg = self.config_snapshot();
        if cfg.security_mode.needs_password() && cfg.password.is_empty() {
            return Err(AutoPairHostError::AuthFailed("host password is not set".into()));
        }
        let body = strip_command_prefix(raw, AUTOPAIR_HELLO_PREFIX);
        let hello = parse_cpace_hello(body).map_err(|e| AutoPairHostError::BadRequest(e.to_string()))?;
        if hello.purpose != "autopair" || hello.totp_code.is_some() {
            return Err(AutoPairHostError::AuthFailed("Send the code inside the encrypted offer.".into()));
        }

        let (answer_env, session) =
            build_cpace_hello_answer(&hello, &cfg.password).map_err(|e| AutoPairHostError::BadRequest(e.to_string()))?;
        self.cpace_sessions
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(sender_key.to_string(), PendingCPace { session, created_at: Instant::now() });
        Ok(format!("{AUTOPAIR_HELLO_ANSWER_PREFIX}{answer_env}"))
    }

    async fn handle_offer(
        self: &Arc<Self>,
        sender_key: &str,
        raw: &str,
        pairing_mode_label: &str,
        require_cpace_only: bool,
    ) -> Result<String, AutoPairHostError> {
        let cfg = self.config_snapshot();
        let body = strip_command_prefix(raw, AUTOPAIR_PREFIX);

        enum ReplyCipher {
            CPace(CPaceSessionKey),
            Pake(crate::pake::PakeServerReplyContext),
            Plain,
        }

        let (plain_payload, reply_cipher) = if is_cpace_message(body) {
            let pending = self
                .cpace_sessions
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(sender_key)
                .map(|p| p.session)
                .ok_or_else(|| AutoPairHostError::AuthFailed("missing or expired CPace hello session".into()))?;
            let dec = decrypt_cpace_message(body, &pending)
                .map_err(|_| AutoPairHostError::AuthFailed("CPace decryption failed (wrong password)".into()))?;
            let wrapper = serde_json::from_str::<Value>(&dec).unwrap_or(Value::Null);
            self.verify_totp(sender_key, wrapper["totp"].as_str(), &cfg)?;
            let offer = wrapper["sealed_offer"].as_str().unwrap_or(&dec).to_string();
            (offer, ReplyCipher::CPace(pending))
        } else if is_pake_request(body) {
            if require_cpace_only {
                return Err(AutoPairHostError::AuthFailed("LAN Local Pair requires CPace (cpace1)".into()));
            }
            if cfg.password.is_empty() {
                return Err(AutoPairHostError::AuthFailed("host password is not set".into()));
            }
            // Audit Finding #6 fix: clear any stale CPace session for this sender when a Tier B PAKE1 request arrives.
            self.cpace_sessions.lock().unwrap_or_else(|p| p.into_inner()).remove(sender_key);
            let (dec, ctx) = decrypt_pake_request(body, &cfg.password)
                .map_err(|_| AutoPairHostError::AuthFailed("PAKE1 decryption failed (wrong password)".into()))?;
            if ctx.purpose != "autopair" {
                return Err(AutoPairHostError::AuthFailed("unexpected PAKE1 pairing purpose".into()));
            }
            self.verify_totp(sender_key, ctx.totp_code.as_deref(), &cfg)?;
            (dec, ReplyCipher::Pake(ctx))
        } else {
            if cfg.security_mode.needs_password() || require_cpace_only {
                return Err(AutoPairHostError::AuthFailed("encrypted CPace/PAKE1 pairing envelope required".into()));
            }
            (body.to_string(), ReplyCipher::Plain)
        };

        let json_str = decompress_payload(&plain_payload).map_err(AutoPairHostError::BadRequest)?;
        let req_val: Value =
            serde_json::from_str(&json_str).map_err(|e| AutoPairHostError::BadRequest(format!("invalid offer JSON: {e}")))?;

        // In Secure / Secure Professional, also verify the optional inner password hash if provided.
        if cfg.security_mode.needs_password()
            && let Some(client_hash) = req_val.get("hash").and_then(Value::as_str).filter(|s| !s.is_empty())
        {
            let expected = sha256_hex(cfg.password.as_bytes());
            if !bool::from(client_hash.to_ascii_lowercase().as_bytes().ct_eq(expected.as_bytes())) {
                return Err(AutoPairHostError::AuthFailed("password hash mismatch".into()));
            }
        }

        let offer_sdp = req_val
            .get("offer")
            .and_then(|o| o.get("sdp"))
            .and_then(Value::as_str)
            .or_else(|| req_val.get("sdp").and_then(Value::as_str))
            .ok_or_else(|| AutoPairHostError::BadRequest("missing offer SDP".into()))?;

        if pairing_mode_label == "local_pair" && require_cpace_only && !cfg.security_mode.needs_password() {
            self.confirm_local(sender_key).await?;
            let current = self.config_snapshot();
            if current.security_mode != cfg.security_mode || current.password != cfg.password {
                return Err(AutoPairHostError::AuthFailed("Host settings changed. Pair again.".into()));
            }
        }

        // Merge host ICE servers with any client-provided ICE servers (e.g. from Cloud Pair TURN creds).
        let mut ice_servers = cfg.ice_servers.clone();
        ice_servers.extend(parse_ice_servers_value(req_val.get("iceServers")));

        let rtc_cfg = RtcPeerConfig {
            ice_servers,
            local_ice: true,
            ice_profile: cfg.ice_profile.clone(),
            udp_addrs: if cfg.loopback_only { vec!["127.0.0.1:0".into()] } else { vec!["0.0.0.0:0".into()] },
            dtls_policy: cfg.dtls_policy,
        };

        let (peer, answer_sdp) = RtcPeer::accept_offer(&rtc_cfg, offer_sdp).await.map_err(AutoPairHostError::Internal)?;
        let peer = Arc::new(peer);
        let session_id = format!("ayp-{}", uuid::Uuid::new_v4().simple());

        self.active_peers.lock().unwrap_or_else(|p| p.into_inner()).insert(
            session_id.clone(),
            ActiveHostPeer {
                sender: sender_key.to_string(),
                candidate_key: match &reply_cipher {
                    ReplyCipher::CPace(key) => Some(key.clone()),
                    _ => None,
                },
                peer: peer.clone(),
                created_at: Instant::now(),
            },
        );

        // Spawn background waiter that hands the opened DTLS 1.3 `"chat"` channel to Engine!
        let incoming_tx = self.incoming_tx.clone();
        let peer_wait = peer.clone();
        let sid_wait = session_id.clone();
        let sender_wait = sender_key.to_string();
        let mode_wait = pairing_mode_label.to_string();
        tokio::spawn(async move {
            if let Ok(Some(channel)) = tokio::time::timeout(Duration::from_secs(45), peer_wait.next_incoming_channel()).await {
                let _ = incoming_tx
                    .send(IncomingPairedSession {
                        session_id: sid_wait,
                        sender_key: sender_wait,
                        pairing_mode: mode_wait,
                        peer: peer_wait,
                        channel,
                        peer_welcome: None,
                    })
                    .await;
            } else {
                peer_wait.close();
            }
        });

        let answer_obj = json!({
            "answer": {"type": "answer", "sdp": answer_sdp},
            "session_id": session_id,
            "server_name": cfg.server_name,
            "server_id": cfg.server_id,
            "server_identity_key": cfg.server_identity_key,
            "pairing_mode": pairing_mode_label,
        });
        let compressed = compress_payload(&answer_obj.to_string());
        let wire_answer = match reply_cipher {
            ReplyCipher::CPace(sess) => {
                encrypt_cpace_message(&compressed, &sess).map_err(|e| AutoPairHostError::Internal(e.to_string()))?
            }
            ReplyCipher::Pake(ctx) => {
                encrypt_pake_response(&compressed, &ctx).map_err(|e| AutoPairHostError::Internal(e.to_string()))?
            }
            ReplyCipher::Plain => compressed,
        };

        Ok(format!("{AUTOPAIR_ANSWER_PREFIX}{wire_answer}"))
    }

    async fn handle_candidates(&self, sender_key: &str, raw: &str) -> Result<String, AutoPairHostError> {
        let body = strip_command_prefix(raw, AUTOPAIR_CANDIDATES_PREFIX);
        let secure = self.config_snapshot().security_mode.needs_password();
        let (decrypted, bound_session) = if is_cpace_message(body) {
            let peers = self.active_peers.lock().unwrap_or_else(|p| p.into_inner());
            peers
                .iter()
                .filter(|(_, peer)| peer.sender == sender_key)
                .find_map(|(sid, peer)| {
                    decrypt_cpace_message(body, peer.candidate_key.as_ref()?).ok().map(|text| (text, Some(sid.clone())))
                })
                .ok_or_else(|| AutoPairHostError::AuthFailed("missing candidate key".into()))?
        } else if secure {
            return Err(AutoPairHostError::AuthFailed("encrypted candidates required".into()));
        } else {
            (body.to_string(), None)
        };
        let plain = decompress_payload(&decrypted).map_err(AutoPairHostError::BadRequest)?;
        let val: Value =
            serde_json::from_str(&plain).map_err(|e| AutoPairHostError::BadRequest(format!("invalid candidates JSON: {e}")))?;
        let sid = val.get("session_id").and_then(Value::as_str).unwrap_or_default();
        if bound_session.is_some_and(|s| s != sid) {
            return Err(AutoPairHostError::AuthFailed("candidate session mismatch".into()));
        }
        let peer = self
            .active_peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(sid)
            .filter(|p| p.sender == sender_key)
            .map(|p| p.peer.clone());
        if let Some(peer) = peer
            && let Some(cands) = val.get("candidates").and_then(Value::as_array)
        {
            for c in cands {
                let s = c.as_str().or_else(|| c.get("candidate").and_then(Value::as_str));
                if let Some(cand) = s {
                    peer.add_remote_candidate(cand).await;
                }
            }
        }
        Ok("/autopair_candidates_ok".into())
    }
}

#[tokio::test]
async fn rotating_senders_share_the_host_budget() {
    let (host, _) = AutoPairHost::new(Default::default());
    for i in 0..21 {
        let err = host
            .handle_command(
                &format!("synthetic-{i}"),
                "/autopair_hello\ninvalid",
                if i % 2 == 0 { "cloud_pair" } else { "bluetooth_pair" },
                false,
            )
            .await
            .unwrap_err();
        assert_eq!(matches!(err, AutoPairHostError::RateLimited), i == 20);
    }
}

#[tokio::test]
async fn lan_approval_is_limited_to_one_offer() {
    let (host, _) = AutoPairHost::new(Default::default());
    let other = host.clone();
    let waiting = tokio::spawn(async move { other.confirm_local("lan:192.0.2.8|synthetic").await });
    tokio::task::yield_now().await;
    let request = host.pending_local().pop().unwrap();
    assert_eq!(request["address"], "192.0.2.8");
    let id = request["id"].as_str().unwrap();
    assert!(host.decide_local(id, true));
    assert!(!host.decide_local(id, true));
    waiting.await.unwrap().unwrap();
}
