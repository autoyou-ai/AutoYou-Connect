// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AutoYou Telegram Link (Mode 6 — Bot API 10.0 Bot-to-Bot, `AYL1` framing)
//! for both **Client** and **Host (Server)** roles.
//!
//! Byte-compatible with `AutoYou-Server/shared/telegram_link.py` and
//! `clients/desktop_runtime/telegram_link_client.py`:
//! - Exact wire frame: `AYL1 <16 lowercase hex req_id>.<1-based index>/<total>\n<chunk>`
//! - `CHUNK_CHARS = 3500`, `MAX_FRAMES = 8`
//! - Bot API 10.0: `getMe`, `deleteWebhook`, `setMySettings({"can_communicate_with_bots": true})`,
//!   `getUpdates`, `sendMessage({"chat_id": "@username", "text": ..., "disable_notification": true})`
//! - Security invariants:
//!   - Reject non-HTTPS Bot API base URLs except loopback (`127.0.0.1` / `localhost` / `[::1]`)
//!   - Host accepts ONLY messages with `from.is_bot == true`
//!   - Host silently drops non-AYL1 messages and disallowed bots (no reply loops / no oracle)
//!   - An unknown device bot is listed for the owner (in memory only) and cannot pair until approved
//!   - Approval does not replace the pairing password
//!   - Sliding-window rate limits: 30/10m known, 6/10m new, 30/10m new pool, 1 error reply/60s/bot

use crate::autopair::{
    AUTOPAIR_ANSWER_PREFIX, AutoPairClient, AutoPairClientResult, AutoPairHost, AutoPairHostError, AutoPairSecurityMode,
    SecurityTier,
};
use crate::http_client::{http_json, is_loopback_host, parse_url};
use autoyou_connect_webrtc::RtcPeerConfig;
use http::Method;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::watch;

pub const DEFAULT_BOT_API_BASE: &str = "https://api.telegram.org";
pub const FRAME_PREFIX: &str = "AYL1";
pub const CHUNK_CHARS: usize = 3500;
pub const MAX_FRAMES: usize = 8;
pub const REASSEMBLY_TTL: Duration = Duration::from_secs(60);
pub const MAX_PENDING_REQUESTS: usize = 64;
pub const MAX_DEVICES: usize = 64;
pub const PING_COMMAND: &str = "/ayl_ping";
pub const PONG_COMMAND: &str = "/ayl_pong";
pub const ERROR_COMMAND: &str = "/ayl_error";

const KNOWN_LIMIT: (usize, Duration) = (30, Duration::from_secs(600));
const NEW_LIMIT: (usize, Duration) = (6, Duration::from_secs(600));
const NEW_POOL_LIMIT: (usize, Duration) = (30, Duration::from_secs(600));
const ERROR_THROTTLE: Duration = Duration::from_secs(60);
const STRANGER_LIMIT: (usize, Duration) = (6, Duration::from_secs(600));
const STRANGER_POOL_LIMIT: (usize, Duration) = (60, Duration::from_secs(600));
pub const MAX_REQUESTS: usize = 16;
pub const REQUEST_TTL: Duration = Duration::from_secs(1800);
pub const APPROVAL_ERROR: &str = "approval_required";

/// A device bot waiting for the owner's approval.
#[derive(Debug, Clone, Serialize)]
pub struct TelegramPairRequest {
    pub bot_id: i64,
    pub username: String,
    pub requested_ms: u64,
    #[serde(skip)]
    seen: Instant,
}

type Requests = Arc<Mutex<Vec<TelegramPairRequest>>>;

/// Record a request, most recently seen last, within a fixed bound.
fn note_request(requests: &Requests, bot_id: i64, username: &str) {
    let mut list = requests.lock().unwrap_or_else(|p| p.into_inner());
    list.retain(|r| r.seen.elapsed() <= REQUEST_TTL);
    let requested_ms = match list.iter().position(|r| r.bot_id == bot_id) {
        Some(index) => list.remove(index).requested_ms,
        None => {
            tracing::info!(%username, "Telegram Link: a device bot is asking to connect");
            autoyou_connect_wire::now_ms()
        }
    };
    if list.len() >= MAX_REQUESTS {
        list.remove(0);
    }
    list.push(TelegramPairRequest { bot_id, username: username.to_string(), requested_ms, seen: Instant::now() });
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub request_id: String,
    pub index: usize,
    pub total: usize,
    pub chunk: String,
}

pub fn new_request_id() -> String {
    let mut buf = [0u8; 8];
    let _ = SystemRandom::new().fill(&mut buf);
    let mut out = String::with_capacity(16);
    for b in buf {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn is_valid_request_id(id: &str) -> bool {
    id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Normalize a bot `@username` or `https://t.me/username` to bare username (or `""` if invalid).
pub fn normalize_bot_username(raw: &str) -> String {
    let mut text = raw.trim();
    if let Some(rest) = text.strip_prefix("https://t.me/").or_else(|| text.strip_prefix("http://t.me/")) {
        text = rest;
    }
    text = text.trim_start_matches('@');
    if let Some((before, _)) = text.split_once('?') {
        text = before;
    }
    text = text.trim_matches('/');
    let bytes = text.as_bytes();
    if bytes.len() < 4 || bytes.len() > 32 {
        return String::new();
    }
    if !bytes[0].is_ascii_alphabetic() {
        return String::new();
    }
    if !bytes[1..].iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
        return String::new();
    }
    text.to_string()
}

/// Split one command into Telegram-sized `AYL1` frames.
pub fn encode_frames(request_id: &str, text: &str, chunk_chars: usize) -> Result<Vec<String>, String> {
    if !is_valid_request_id(request_id) {
        return Err("Telegram Link request ids must be 16 lowercase hex characters".into());
    }
    if text.is_empty() {
        return Err("nothing to send".into());
    }
    if chunk_chars == 0 {
        return Err("chunk_chars must be positive".into());
    }
    let chars: Vec<char> = text.chars().collect();
    let total = chars.len().div_ceil(chunk_chars);
    if total > MAX_FRAMES {
        return Err("pairing message is too long for Telegram Link".into());
    }
    let mut frames = Vec::with_capacity(total);
    for (idx, chunk) in chars.chunks(chunk_chars).enumerate() {
        let part: String = chunk.iter().collect();
        frames.push(format!("{FRAME_PREFIX} {request_id}.{}/{total}\n{part}", idx + 1));
    }
    Ok(frames)
}

/// Parse one incoming Telegram message as an `AYL1` frame.
pub fn parse_frame(text: &str) -> Option<Frame> {
    let rest = text.strip_prefix("AYL1 ")?;
    let (header, chunk) = rest.split_once('\n')?;
    let (req_id, frac) = header.split_once('.')?;
    if !is_valid_request_id(req_id) {
        return None;
    }
    let (idx_str, tot_str) = frac.split_once('/')?;
    if idx_str.is_empty() || tot_str.is_empty() || idx_str.starts_with('0') || tot_str.starts_with('0') {
        return None;
    }
    let index: usize = idx_str.parse().ok()?;
    let total: usize = tot_str.parse().ok()?;
    if total == 0 || total > MAX_FRAMES || index == 0 || index > total {
        return None;
    }
    if chunk.is_empty() || chunk.chars().count() > CHUNK_CHARS {
        return None;
    }
    Some(Frame { request_id: req_id.to_string(), index, total, chunk: chunk.to_string() })
}

struct PendingAssembly {
    started: Instant,
    total: usize,
    parts: BTreeMap<usize, String>,
}

/// Bounded multi-frame reassembler keyed by `(sender_key, request_id)`.
pub struct FrameAssembler {
    ttl: Duration,
    max_pending: usize,
    pending: HashMap<(String, String), PendingAssembly>,
    order: VecDeque<(String, String)>,
}

impl Default for FrameAssembler {
    fn default() -> Self {
        Self::new(REASSEMBLY_TTL, MAX_PENDING_REQUESTS)
    }
}

impl FrameAssembler {
    pub fn new(ttl: Duration, max_pending: usize) -> Self {
        Self { ttl, max_pending, pending: HashMap::new(), order: VecDeque::new() }
    }

    fn expire(&mut self) {
        let ttl = self.ttl;
        self.pending.retain(|_, v| v.started.elapsed() <= ttl);
        self.order.retain(|k| self.pending.contains_key(k));
    }

    pub fn add(&mut self, sender_key: &str, frame: Frame) -> Option<String> {
        self.expire();
        if frame.total == 1 {
            return Some(frame.chunk);
        }
        let key = (sender_key.to_string(), frame.request_id);
        if !self.pending.contains_key(&key) {
            while self.pending.len() >= self.max_pending {
                if let Some(oldest) = self.order.pop_front() {
                    self.pending.remove(&oldest);
                } else {
                    break;
                }
            }
            self.order.push_back(key.clone());
            self.pending
                .insert(key.clone(), PendingAssembly { started: Instant::now(), total: frame.total, parts: BTreeMap::new() });
        }
        let entry = self.pending.get_mut(&key)?;
        if entry.total != frame.total {
            self.pending.remove(&key);
            return None;
        }
        entry.parts.insert(frame.index, frame.chunk);
        if entry.parts.len() < entry.total {
            return None;
        }
        let completed = self.pending.remove(&key)?;
        let mut assembled = String::new();
        for idx in 1..=completed.total {
            assembled.push_str(completed.parts.get(&idx)?);
        }
        Some(assembled)
    }
}

/// Sliding-window rate limiter matching `SlidingWindowLimiter` in `shared/telegram_link.py`.
pub struct SlidingWindowLimiter {
    limit: usize,
    window: Duration,
    events: HashMap<String, VecDeque<Instant>>,
}

impl SlidingWindowLimiter {
    pub fn new(limit: usize, window: Duration) -> Self {
        Self { limit, window, events: HashMap::new() }
    }

    pub fn allow(&mut self, key: &str) -> bool {
        let now = Instant::now();
        let window = self.window;
        let q = self.events.entry(key.to_string()).or_default();
        while let Some(front) = q.front() {
            if now.duration_since(*front) > window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= self.limit {
            return false;
        }
        q.push_back(now);
        if self.events.len() > 4096 {
            self.events.retain(|_, v| !v.is_empty());
        }
        true
    }
}

// ===========================================================================
// Telegram Bot API 10.0 HTTP Client
// ===========================================================================

pub fn validate_bot_api_base(base_url: &str) -> Result<String, String> {
    let trimmed = base_url.trim().trim_end_matches('/');
    let url = if trimmed.is_empty() { DEFAULT_BOT_API_BASE } else { trimmed };
    let parsed = parse_url(url)?;
    if !parsed.https && !is_loopback_host(&parsed.host) {
        return Err("Telegram Bot API base URL must use HTTPS (HTTP allowed only for loopback stand-ins)".into());
    }
    Ok(url.to_string())
}

#[derive(Debug, Clone)]
pub struct BotIdentity {
    pub id: i64,
    pub username: String,
    pub first_name: String,
    pub can_communicate_with_bots: Option<bool>,
}

#[derive(Clone)]
pub struct TelegramBotApi {
    bot_token: String,
    base_url: String,
}

impl std::fmt::Debug for TelegramBotApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelegramBotApi").field("base_url", &self.base_url).finish_non_exhaustive()
    }
}

impl TelegramBotApi {
    pub fn new(bot_token: &str, api_base: Option<&str>) -> Result<Self, String> {
        let token = bot_token.trim();
        if token.is_empty() || !token.contains(':') {
            return Err("invalid Telegram bot token (expected <id>:<secret> from @BotFather)".into());
        }
        let base_url = validate_bot_api_base(api_base.unwrap_or(DEFAULT_BOT_API_BASE))?;
        Ok(Self { bot_token: token.to_string(), base_url })
    }

    async fn call(&self, method_name: &str, payload: Option<&Value>, timeout: Duration) -> Result<Value, String> {
        let url = format!("{}/bot{}/{}", self.base_url, self.bot_token, method_name);
        let (status, _, body) = http_json(Method::POST, &url, &[], payload, timeout, false).await?;
        if body.get("ok").and_then(Value::as_bool) != Some(true) {
            let desc = body.get("description").and_then(Value::as_str).unwrap_or("Telegram Bot API request failed");
            return Err(format!("Telegram {method_name} failed (HTTP {}): {desc}", status.as_u16()));
        }
        Ok(body.get("result").cloned().unwrap_or(Value::Null))
    }

    pub async fn get_me(&self) -> Result<BotIdentity, String> {
        let res = self.call("getMe", Some(&json!({})), Duration::from_secs(15)).await?;
        let id = res.get("id").and_then(Value::as_i64).ok_or_else(|| "getMe missing id".to_string())?;
        let username = res.get("username").and_then(Value::as_str).unwrap_or_default().to_string();
        if username.is_empty() {
            return Err("bot does not have a @username".into());
        }
        let first_name = res.get("first_name").and_then(Value::as_str).unwrap_or_default().to_string();
        let can_b2b = res.get("can_communicate_with_bots").and_then(Value::as_bool);
        Ok(BotIdentity { id, username, first_name, can_communicate_with_bots: can_b2b })
    }

    pub async fn delete_webhook(&self, drop_pending_updates: bool) -> Result<(), String> {
        let _ = self
            .call("deleteWebhook", Some(&json!({"drop_pending_updates": drop_pending_updates})), Duration::from_secs(15))
            .await?;
        Ok(())
    }

    /// Enable Telegram Bot API 10.0 Bot-to-Bot Communication Mode.
    pub async fn enable_bot_to_bot(&self) -> Result<(), String> {
        let _ = self.call("setMySettings", Some(&json!({"can_communicate_with_bots": true})), Duration::from_secs(15)).await?;
        Ok(())
    }

    pub async fn get_updates(&self, offset: Option<i64>, timeout_secs: u64) -> Result<Vec<Value>, String> {
        let mut body = json!({
            "timeout": timeout_secs,
            "allowed_updates": ["message"],
        });
        if let Some(off) = offset {
            body["offset"] = json!(off);
        }
        let http_timeout = Duration::from_secs(timeout_secs + 12);
        let res = self.call("getUpdates", Some(&body), http_timeout).await?;
        Ok(res.as_array().cloned().unwrap_or_default())
    }

    pub async fn send_message(&self, target_username: &str, text: &str) -> Result<(), String> {
        let norm = normalize_bot_username(target_username);
        if norm.is_empty() {
            return Err("invalid target bot @username".into());
        }
        let _ = self
            .call(
                "sendMessage",
                Some(&json!({
                    "chat_id": format!("@{norm}"),
                    "text": text,
                    "disable_notification": true,
                })),
                Duration::from_secs(15),
            )
            .await?;
        Ok(())
    }

    pub async fn send_frames(&self, target_username: &str, request_id: &str, command: &str) -> Result<(), String> {
        let frames = encode_frames(request_id, command, CHUNK_CHARS)?;
        for frame in frames {
            self.send_message(target_username, &frame).await?;
        }
        Ok(())
    }
}

// ===========================================================================
// Client-side Telegram Link
// ===========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramPong {
    pub v: u32,
    pub enrolled: bool,
    /// The owner has not approved this device on the computer yet.
    #[serde(default)]
    pub approval_required: bool,
    pub host_username: String,
    pub client_username: String,
    pub latency_ms: u64,
}

pub struct TelegramLinkClient {
    api: TelegramBotApi,
    next_offset: Mutex<Option<i64>>,
}

impl TelegramLinkClient {
    pub fn new(device_bot_token: &str, api_base: Option<&str>) -> Result<Self, String> {
        Ok(Self { api: TelegramBotApi::new(device_bot_token, api_base)?, next_offset: Mutex::new(None) })
    }

    /// Verify bot identity, clear any stale webhook, enable Bot-to-Bot mode, and flush old updates.
    pub async fn prepare(&self) -> Result<BotIdentity, String> {
        let me = self.api.get_me().await?;
        let _ = self.api.delete_webhook(false).await;
        self.api.enable_bot_to_bot().await?;
        // Advance offset past stale queued updates so we only read replies to our new requests.
        if let Ok(stale) = self.api.get_updates(None, 0).await
            && let Some(max_id) = stale.iter().filter_map(|u| u.get("update_id").and_then(Value::as_i64)).max()
        {
            *self.next_offset.lock().unwrap_or_else(|p| p.into_inner()) = Some(max_id + 1);
        }
        Ok(me)
    }

    /// Send one AutoPair/Link command to `@host_bot_username` and wait for the reassembled reply.
    pub async fn exchange(&self, host_bot_username: &str, command: &str, timeout: Duration) -> Result<String, String> {
        let target = normalize_bot_username(host_bot_username);
        if target.is_empty() {
            return Err("invalid computer bot @username".into());
        }
        let req_id = new_request_id();
        self.api.send_frames(&target, &req_id, command).await?;

        let deadline = Instant::now() + timeout;
        let mut assembler = FrameAssembler::default();
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let poll_secs = remaining.as_secs().clamp(1, 5);
            let offset = *self.next_offset.lock().unwrap_or_else(|p| p.into_inner());
            let updates = match self.api.get_updates(offset, poll_secs).await {
                Ok(u) => u,
                Err(e) => {
                    if Instant::now() >= deadline {
                        return Err(e);
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    continue;
                }
            };
            for upd in updates {
                if let Some(uid) = upd.get("update_id").and_then(Value::as_i64) {
                    let mut off = self.next_offset.lock().unwrap_or_else(|p| p.into_inner());
                    *off = Some(off.map_or(uid + 1, |cur| cur.max(uid + 1)));
                }
                let Some(msg) = upd.get("message") else { continue };
                let Some(from) = msg.get("from") else { continue };
                if from.get("is_bot").and_then(Value::as_bool) != Some(true) {
                    continue;
                }
                let sender_user = from.get("username").and_then(Value::as_str).unwrap_or_default();
                if !sender_user.eq_ignore_ascii_case(&target) {
                    continue;
                }
                let Some(text) = msg.get("text").and_then(Value::as_str) else { continue };
                let Some(frame) = parse_frame(text) else { continue };
                if frame.request_id != req_id {
                    continue;
                }
                if let Some(full) = assembler.add(&target.to_ascii_lowercase(), frame) {
                    if let Some(err_code) = full.strip_prefix(&format!("{ERROR_COMMAND}\n")) {
                        if err_code.trim() == APPROVAL_ERROR {
                            return Err("Approve this device on your computer first: open its Telegram Link settings and \
                                        choose Approve. Then try again."
                                .into());
                        }
                        return Err(format!("Telegram Link host error: {}", err_code.trim()));
                    }
                    return Ok(full);
                }
            }
        }
        Err(format!("timed out waiting for Telegram Link reply from @{target}"))
    }

    /// Ping `@host_bot_username` with `/ayl_ping` to confirm Bot-to-Bot reachability and enrollment.
    pub async fn ping(&self, host_bot_username: &str, timeout: Duration) -> Result<TelegramPong, String> {
        let me = self.prepare().await?;
        let target = normalize_bot_username(host_bot_username);
        let start = Instant::now();
        let reply = self.exchange(&target, PING_COMMAND, timeout).await?;
        let body = reply.strip_prefix(&format!("{PONG_COMMAND}\n")).ok_or_else(|| format!("unexpected ping reply: {reply}"))?;
        let val: Value = serde_json::from_str(body.trim()).map_err(|e| format!("invalid pong JSON: {e}"))?;
        Ok(TelegramPong {
            v: val.get("v").and_then(Value::as_u64).unwrap_or(1) as u32,
            enrolled: val.get("enrolled").and_then(Value::as_bool).unwrap_or(false),
            approval_required: val.get("approval").and_then(Value::as_str) == Some("required"),
            host_username: target,
            client_username: me.username,
            latency_ms: start.elapsed().as_millis() as u64,
        })
    }

    /// Full client-side Telegram Link pairing (Tier A CPace, Tier B PAKE1, or Normal)
    /// returning a live DTLS 1.3 WebRTC `"chat"` DataChannel!
    #[allow(clippy::too_many_arguments)]
    pub async fn pair(
        &self,
        host_bot_username: &str,
        password: &str,
        totp_code: Option<&str>,
        security_mode: AutoPairSecurityMode,
        tier: SecurityTier,
        rtc_cfg: &RtcPeerConfig,
        timeout: Duration,
    ) -> Result<AutoPairClientResult, String> {
        let _me = self.prepare().await?;
        let target = normalize_bot_username(host_bot_username);
        if target.is_empty() {
            return Err("invalid computer bot @username".into());
        }

        let (offer_cmd, pending) = if security_mode.needs_password() && tier == SecurityTier::TierA {
            if password.is_empty() {
                return Err("password is required for Secure / Secure Professional Telegram Link".into());
            }
            let (hello_cmd, hs) = AutoPairClient::start_hello(password, totp_code, None)?;
            let hello_ans = self.exchange(&target, &hello_cmd, timeout).await?;
            AutoPairClient::finish_hello_and_build_offer(&hello_ans, &hs, password, rtc_cfg).await?
        } else {
            AutoPairClient::build_direct_offer(security_mode, password, totp_code, rtc_cfg).await?
        };

        let answer_cmd = self.exchange(&target, &offer_cmd, timeout).await?;
        AutoPairClient::complete_answer(&answer_cmd, pending, "telegram_link", Duration::from_secs(25)).await
    }
}

// ===========================================================================
// Host (Server)-side Telegram Link
// ===========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrolledTelegramDevice {
    pub bot_id: i64,
    pub username: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelegramLinkHostState {
    pub enabled: bool,
    pub allow_new_devices: bool,
    /// Unknown device bots wait for the owner. On for state saved before this existed.
    #[serde(default = "enabled_by_default")]
    pub require_approval: bool,
    /// Device bots the owner allowed by @username before they wrote; each is
    /// pinned to its bot id the first time it writes.
    #[serde(default)]
    pub added_usernames: Vec<String>,
    #[serde(default)]
    pub api_base: Option<String>,
    #[serde(default)]
    pub bot_username: String,
    #[serde(default)]
    pub devices: BTreeMap<String, EnrolledTelegramDevice>,
}

impl Default for TelegramLinkHostState {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_new_devices: true,
            require_approval: true,
            added_usernames: Vec::new(),
            api_base: None,
            bot_username: String::new(),
            devices: BTreeMap::new(),
        }
    }
}

fn enabled_by_default() -> bool {
    true
}

/// Live background Telegram Link Host poller (Bot API 10.0 Bot-to-Bot).
pub struct TelegramLinkHost {
    state: Arc<Mutex<TelegramLinkHostState>>,
    state_path: Option<PathBuf>,
    stop_tx: watch::Sender<bool>,
    bot_username: String,
    requests: Requests,
}

impl TelegramLinkHost {
    /// Start polling `getUpdates` for this host's bot token, enabling Bot-to-Bot mode
    /// and dispatching valid `AYL1` pairing commands to `autopair_host`.
    pub async fn start(
        host_bot_token: &str,
        api_base: Option<&str>,
        initial_state: TelegramLinkHostState,
        state_path: Option<PathBuf>,
        autopair_host: Arc<AutoPairHost>,
    ) -> Result<Self, String> {
        let api = TelegramBotApi::new(host_bot_token, api_base)?;
        let me = api.get_me().await?;
        let _ = api.delete_webhook(false).await;
        api.enable_bot_to_bot().await?;

        let mut st = initial_state;
        st.enabled = true;
        st.bot_username = me.username.clone();
        if let Some(ref p) = state_path {
            save_host_state(p, &st);
        }
        let state = Arc::new(Mutex::new(st));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let requests: Requests = Arc::default();
        let bg_requests = requests.clone();
        let bg_state = state.clone();
        let bg_path = state_path.clone();
        tokio::spawn(async move {
            let mut offset: Option<i64> = None;
            let mut assembler = FrameAssembler::default();
            let mut known_limiter = SlidingWindowLimiter::new(KNOWN_LIMIT.0, KNOWN_LIMIT.1);
            let mut new_limiter = SlidingWindowLimiter::new(NEW_LIMIT.0, NEW_LIMIT.1);
            let mut new_pool_limiter = SlidingWindowLimiter::new(NEW_POOL_LIMIT.0, NEW_POOL_LIMIT.1);
            let mut last_error_sent: HashMap<i64, Instant> = HashMap::new();
            let mut stranger_limiter = SlidingWindowLimiter::new(STRANGER_LIMIT.0, STRANGER_LIMIT.1);
            let mut stranger_pool = SlidingWindowLimiter::new(STRANGER_POOL_LIMIT.0, STRANGER_POOL_LIMIT.1);

            while !*stop_rx.borrow() {
                let updates = tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = api.get_updates(offset, 2) => match res {
                        Ok(u) => u,
                        Err(err) => {
                            tracing::debug!(%err, "Telegram Link getUpdates transient error");
                            tokio::time::sleep(Duration::from_secs(2)).await;
                            continue;
                        }
                    }
                };
                for upd in updates {
                    if let Some(uid) = upd.get("update_id").and_then(Value::as_i64) {
                        offset = Some(offset.map_or(uid + 1, |cur| cur.max(uid + 1)));
                    }
                    let Some(msg) = upd.get("message") else { continue };
                    let Some(from) = msg.get("from") else { continue };
                    // Security invariant: ignore non-bot messages silently (never reply to humans or self).
                    if from.get("is_bot").and_then(Value::as_bool) != Some(true) {
                        continue;
                    }
                    let bot_id = from.get("id").and_then(Value::as_i64).unwrap_or(0);
                    if bot_id == 0 || bot_id == me.id {
                        continue;
                    }
                    let username = normalize_bot_username(from.get("username").and_then(Value::as_str).unwrap_or_default());
                    if username.is_empty() {
                        continue;
                    }
                    let Some(text) = msg.get("text").and_then(Value::as_str) else { continue };
                    let Some(frame) = parse_frame(text) else { continue };

                    let bot_key = bot_id.to_string();
                    let (enrolled, allow_new, require_approval) = {
                        let mut guard = bg_state.lock().unwrap_or_else(|p| p.into_inner());
                        let mut enrolled = guard.devices.contains_key(&bot_key);
                        let added = guard.added_usernames.iter().position(|name| name.eq_ignore_ascii_case(&username));
                        if !enrolled
                            && let Some(index) = added
                            && guard.devices.len() < MAX_DEVICES
                        {
                            // Added by @username: the first bot with that name is the one, from now on by id.
                            guard.added_usernames.remove(index);
                            guard.devices.insert(
                                bot_key.clone(),
                                EnrolledTelegramDevice {
                                    bot_id,
                                    username: username.clone(),
                                    first_seen_ms: autoyou_connect_wire::now_ms(),
                                    last_seen_ms: 0,
                                },
                            );
                            if let Some(ref p) = bg_path {
                                save_host_state(p, &guard);
                            }
                            enrolled = true;
                        }
                        (enrolled, guard.allow_new_devices, guard.require_approval)
                    };
                    if !enrolled && !allow_new {
                        // Silently drop disallowed unknown bots (no oracle!).
                        continue;
                    }

                    let req_id = frame.request_id.clone();
                    let Some(assembled) = assembler.add(&bot_key, frame) else {
                        continue;
                    };

                    if !enrolled && require_approval {
                        let command = assembled.trim();
                        let ping = command == PING_COMMAND;
                        if !ping && !command.starts_with("/autopair_hello\n") && !command.starts_with("/autopair\n") {
                            continue;
                        }
                        note_request(&bg_requests, bot_id, &username);
                        if stranger_pool.allow("__strangers__") && stranger_limiter.allow(&bot_key) {
                            let reply = if ping {
                                format!("{PONG_COMMAND}\n{}", json!({"v": 1, "enrolled": false, "approval": "required"}))
                            } else {
                                format!("{ERROR_COMMAND}\n{APPROVAL_ERROR}")
                            };
                            let _ = api.send_frames(&username, &req_id, &reply).await;
                        }
                        continue;
                    }

                    // Rate limits (sliding windows)
                    let allowed = if enrolled {
                        known_limiter.allow(&bot_key)
                    } else {
                        new_pool_limiter.allow("__new_pool__") && new_limiter.allow(&bot_key)
                    };
                    if !allowed {
                        maybe_send_error(&api, &username, bot_id, &req_id, "rate_limited", &mut last_error_sent).await;
                        continue;
                    }

                    let cmd_trimmed = assembled.trim();
                    if cmd_trimmed == PING_COMMAND {
                        let pong = format!("{PONG_COMMAND}\n{}", json!({"v": 1, "enrolled": enrolled}));
                        let _ = api.send_frames(&username, &req_id, &pong).await;
                        continue;
                    }

                    if !cmd_trimmed.starts_with("/autopair_hello\n")
                        && !cmd_trimmed.starts_with("/autopair\n")
                        && !cmd_trimmed.starts_with("/autopair_candidates\n")
                    {
                        maybe_send_error(&api, &username, bot_id, &req_id, "unsupported_command", &mut last_error_sent).await;
                        continue;
                    }

                    let sender_key = format!("tg:{bot_id}");
                    match autopair_host.handle_command(&sender_key, cmd_trimmed, "telegram_link", false).await {
                        Ok(reply) => {
                            let is_success = reply.starts_with(AUTOPAIR_ANSWER_PREFIX);
                            if let Err(err) = api.send_frames(&username, &req_id, &reply).await {
                                tracing::warn!(%err, "Telegram Link failed to send reply frames");
                                maybe_send_error(&api, &username, bot_id, &req_id, "response_too_large", &mut last_error_sent)
                                    .await;
                                continue;
                            }
                            // Security invariant: enroll device bot ONLY after a real `/autopair_answer\n`!
                            if is_success {
                                let now = autoyou_connect_wire::now_ms();
                                let mut guard = bg_state.lock().unwrap_or_else(|p| p.into_inner());
                                if guard.devices.contains_key(&bot_key) || guard.devices.len() < MAX_DEVICES {
                                    let entry = guard.devices.entry(bot_key.clone()).or_insert(EnrolledTelegramDevice {
                                        bot_id,
                                        username: username.clone(),
                                        first_seen_ms: now,
                                        last_seen_ms: now,
                                    });
                                    entry.username = username.clone();
                                    entry.last_seen_ms = now;
                                    if let Some(ref p) = bg_path {
                                        save_host_state(p, &guard);
                                    }
                                }
                            }
                        }
                        Err(AutoPairHostError::RateLimited) => {
                            maybe_send_error(&api, &username, bot_id, &req_id, "rate_limited", &mut last_error_sent).await;
                        }
                        Err(_) => {
                            maybe_send_error(&api, &username, bot_id, &req_id, "unreadable_request", &mut last_error_sent).await;
                        }
                    }
                }
            }
        });

        Ok(Self { state, state_path, stop_tx, bot_username: me.username, requests })
    }

    pub fn bot_username(&self) -> &str {
        &self.bot_username
    }

    pub fn snapshot(&self) -> TelegramLinkHostState {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Device bots waiting for approval, newest first.
    pub fn pending_requests(&self) -> Vec<TelegramPairRequest> {
        let mut list = self.requests.lock().unwrap_or_else(|p| p.into_inner());
        list.retain(|r| r.seen.elapsed() <= REQUEST_TTL);
        list.iter().rev().cloned().collect()
    }

    fn take_request(&self, bot_id: &str) -> Option<TelegramPairRequest> {
        let mut list = self.requests.lock().unwrap_or_else(|p| p.into_inner());
        list.retain(|r| r.seen.elapsed() <= REQUEST_TTL);
        let index = list.iter().position(|r| r.bot_id.to_string() == bot_id.trim())?;
        Some(list.remove(index))
    }

    /// Allow a device bot that asked to connect. Only listed requests can be approved.
    pub fn approve_device(&self, bot_id: &str) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if guard.devices.len() >= MAX_DEVICES {
            return false;
        }
        let Some(request) = self.take_request(bot_id) else { return false };
        guard.devices.insert(
            request.bot_id.to_string(),
            EnrolledTelegramDevice {
                bot_id: request.bot_id,
                username: request.username,
                first_seen_ms: autoyou_connect_wire::now_ms(),
                last_seen_ms: 0,
            },
        );
        if let Some(ref p) = self.state_path {
            save_host_state(p, &guard);
        }
        true
    }

    pub fn dismiss_request(&self, bot_id: &str) -> bool {
        self.take_request(bot_id).is_some()
    }

    /// Who can connect: "approve" (new bots ask first), "listed" (only allowed
    /// bots) or "anyone" (the pairing password decides).
    pub fn set_policy(&self, policy: &str) -> Result<(), String> {
        let (allow_new, approval) = match policy {
            "approve" => (true, true),
            "listed" => (false, true),
            "anyone" => (true, false),
            _ => return Err("Choose who can connect: approve, listed or anyone.".into()),
        };
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.allow_new_devices = allow_new;
        guard.require_approval = approval;
        if let Some(ref p) = self.state_path {
            save_host_state(p, &guard);
        }
        Ok(())
    }

    /// Allow a device bot by @username before it has written.
    pub fn add_username(&self, raw: &str) -> Result<String, String> {
        let name = normalize_bot_username(raw);
        if name.is_empty() {
            return Err("Enter a bot username, such as @my_phone_autoyou_bot.".into());
        }
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        if guard.devices.values().any(|d| d.username.eq_ignore_ascii_case(&name))
            || guard.added_usernames.iter().any(|n| n.eq_ignore_ascii_case(&name))
        {
            return Ok(name);
        }
        if guard.added_usernames.len() >= 32 {
            return Err("Remove a device bot before adding another.".into());
        }
        guard.added_usernames.push(name.clone());
        if let Some(ref p) = self.state_path {
            save_host_state(p, &guard);
        }
        Ok(name)
    }

    pub fn set_allow_new_devices(&self, allow: bool) {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        guard.allow_new_devices = allow;
        if let Some(ref p) = self.state_path {
            save_host_state(p, &guard);
        }
    }

    pub fn remove_device(&self, bot_id_or_username: &str) -> bool {
        let norm = normalize_bot_username(bot_id_or_username);
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let before = guard.added_usernames.len();
        guard.added_usernames.retain(|n| !n.eq_ignore_ascii_case(&norm));
        let removed = if guard.added_usernames.len() != before || guard.devices.remove(bot_id_or_username.trim()).is_some() {
            true
        } else if !norm.is_empty() {
            let key = guard.devices.iter().find(|(_, d)| d.username.eq_ignore_ascii_case(&norm)).map(|(k, _)| k.clone());
            key.is_some_and(|k| guard.devices.remove(&k).is_some())
        } else {
            false
        };
        if removed && let Some(ref p) = self.state_path {
            save_host_state(p, &guard);
        }
        removed
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for TelegramLinkHost {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn maybe_send_error(
    api: &TelegramBotApi,
    username: &str,
    bot_id: i64,
    req_id: &str,
    code: &str,
    last_sent: &mut HashMap<i64, Instant>,
) {
    if let Some(prev) = last_sent.get(&bot_id)
        && prev.elapsed() < ERROR_THROTTLE
    {
        return;
    }
    last_sent.insert(bot_id, Instant::now());
    let _ = api.send_frames(username, req_id, &format!("{ERROR_COMMAND}\n{code}")).await;
}

fn save_host_state(path: &Path, state: &TelegramLinkHostState) {
    if let Ok(bytes) = serde_json::to_vec_pretty(state) {
        let _ = autoyou_connect_auth::store::write_atomic(path, &bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ayl1_conformance_vector_and_reassembly() {
        // Exact conformance vector from AutoYou-Server/shared/telegram_link.py
        let frames = encode_frames("0123456789abcdef", "/ayl_ping", CHUNK_CHARS).unwrap();
        assert_eq!(frames, vec!["AYL1 0123456789abcdef.1/1\n/ayl_ping"]);

        let multi = encode_frames("0123456789abcdef", &"A".repeat(7500), CHUNK_CHARS).unwrap();
        assert_eq!(multi.len(), 3);
        let mut asm = FrameAssembler::default();
        assert!(asm.add("bot1", parse_frame(&multi[1]).unwrap()).is_none());
        assert!(asm.add("bot1", parse_frame(&multi[0]).unwrap()).is_none());
        let joined = asm.add("bot1", parse_frame(&multi[2]).unwrap()).unwrap();
        assert_eq!(joined.len(), 7500);
    }

    #[test]
    fn username_normalization_and_https_enforcement() {
        assert_eq!(normalize_bot_username("@AutoYou_Host_Bot"), "AutoYou_Host_Bot");
        assert_eq!(normalize_bot_username("https://t.me/AutoYou_Host_Bot?start=1"), "AutoYou_Host_Bot");
        assert_eq!(normalize_bot_username("bad bot!"), "");
        assert!(validate_bot_api_base("http://127.0.0.1:9999").is_ok());
        assert!(validate_bot_api_base("https://api.telegram.org").is_ok());
        assert!(validate_bot_api_base("http://example.com").is_err());
    }
}
