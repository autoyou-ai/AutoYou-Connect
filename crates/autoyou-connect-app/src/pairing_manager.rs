// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Full multi-mode pairing manager integrated into [`crate::Engine`].
//!
//! Coordinates both **Host (Server)** and **Client** lifecycle across all five
//! AutoYou WebRTC DTLS 1.3 pairing modes (plus existing `/otp` and Connect tickets):
//! - Auto Pair (Mode 2: copy-paste `/autopair_hello` + `/autopair` + `/autopair_answer`)
//! - Local Pair (Mode 4: opt-in LAN HTTP `/api/autopair_hello` + `/api/autopair`)
//! - Telegram Link (Mode 6: Bot API 10.0 Bot-to-Bot `AYL1` framing, auto-started on restart)
//! - Cloud Pair (Mode 3: `app.autoyou.me` OAuth PKCE S256, X25519 key pinning, SSE relay)
//! - Bluetooth Pair (Mode 5: native BLE GATT via `btleplug` & `ble-peripheral-rust` + target pinning)
//!
//! All state persists inside `state_dir` (strictly honoring `AUTOYOU_TEST_ROOT`).

use crate::engine::{ApiError, CANNOT_SAVE, NO_SECURE_KEY};
use autoyou_connect::wire::pap::scrub_pap_text;
use autoyou_connect_pairing::autopair::{
    AutoPairClient, AutoPairClientPending, AutoPairClientResult, AutoPairHost, AutoPairHostConfig, AutoPairSecurityMode,
    IncomingPairedSession, SecurityTier,
};
use autoyou_connect_pairing::bluetooth_pair::BluetoothTargetStore;
#[cfg(not(target_os = "android"))]
use autoyou_connect_pairing::bluetooth_pair::{BlePeripheralHost, BluetoothPairClient, BtleplugClient, DiscoveredBleTarget};
use autoyou_connect_pairing::cloud_pair::{CloudPairClient, CloudPairHost, CloudPairState, oauth_providers, start_oauth_login};
use autoyou_connect_pairing::cpace::CPaceClientHandshake;
use autoyou_connect_pairing::local_pair::{LocalPairClient, LocalPairHost};
use autoyou_connect_pairing::peer_link::{
    COMMAND_OFFER, PeerAnswerResult, PeerLinkEngine, PeerPairCodec, PendingPeerLinkOffer, build_peer_authenticator_share_url,
    extract_peer_authenticator, generate_authenticator, inspect_peer_link_input, now_epoch_secs,
};
use autoyou_connect_pairing::telegram_link::{
    TelegramLinkClient, TelegramLinkHost, TelegramLinkHostState, TelegramPong, normalize_bot_username,
};
use autoyou_connect_webrtc::{DtlsPolicy, IceServerSpec, RtcPeerConfig};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// Where a pairing error came from. The same technical text can need different words: an answer that
/// can't be read is a wrong paste in Auto Pair, but a refused password in Cloud Pair.
#[derive(Debug, Clone, Copy)]
enum PairingWay {
    /// Auto Pair when this device turns the other device's text into a reply.
    AutoPairReply,
    AutoPair,
    LocalPair,
    TelegramLink,
    CloudPair,
    BluetoothPair,
    PeerLink,
}

const TOO_MANY_TRIES: &str = "Too many attempts. Wait a few minutes, then try again.";
const PASSWORD_REFUSED: &str = "The other device didn't accept the password or 6-digit code. Check them, then try again.";
/// The other side said no, but its reason does not reach this device.
const REQUEST_REFUSED: &str = "The other device didn't accept this. Check the password and 6-digit code, and that a password is \
                               set there. If it still fails, update AutoYou on both devices.";
const COULD_NOT_CONNECT: &str =
    "The two devices couldn't connect to each other. Use the same network, or add a call helper server in Settings.";
const NO_USABLE_NETWORK: &str =
    "AutoYou Connect couldn't use this device's network. Check your network connection, then try again.";
const PEER_LINK_KEY_INCOMPLETE: &str =
    "That isn't a full Peer Link key. Copy all of it from the other device, then paste it again.";
const PEER_LINK_TEXT_INCOMPLETE: &str =
    "That isn't a complete Peer Link invitation or reply. Copy all of it from the other device, then paste it again.";
const PEER_LINK_IS_A_REPLY: &str = "That is a reply, not an invitation. Paste it on the device that made the invitation.";
const PEER_LINK_IS_ANOTHER_INVITE: &str =
    "That is another kind of invite, not a Peer Link invitation. To use it, choose Join in AutoYou Connect.";
const PEER_LINK_IS_AN_INVITATION: &str =
    "That is an invitation, not a reply. Open it on the other device, then paste the reply it makes here.";
const ANSWER_NOT_UNDERSTOOD: &str =
    "AutoYou Connect couldn't read the other device's answer. Update AutoYou on both devices, then try again.";

/// Say a pairing error in plain words and keep the technical text in the log. The pairing crate leaves
/// passwords, codes and bot tokens out of its errors; scrubbing also covers text from the other side.
fn plain_pairing_error(way: PairingWay, technical: &str) -> String {
    let (detail, _) = scrub_pap_text(technical, 600);
    tracing::warn!(?way, error = %detail, "pairing failed");
    // The pairing crate already says this one in plain words.
    if technical.starts_with("Approve this device on your computer first") {
        return technical.to_string();
    }
    let text = technical.to_ascii_lowercase();
    let words: fn(&str) -> &'static str = match way {
        PairingWay::AutoPairReply => return refused_paste_words(&text).to_string(),
        PairingWay::PeerLink => return peer_link_words(&text).to_string(),
        PairingWay::AutoPair => auto_pair_words,
        PairingWay::LocalPair => local_pair_words,
        PairingWay::TelegramLink => telegram_link_words,
        PairingWay::CloudPair => cloud_pair_words,
        PairingWay::BluetoothPair => bluetooth_pair_words,
    };
    shared_pairing_words(&text).unwrap_or_else(|| words(&text)).to_string()
}

fn has_any(text: &str, parts: &[&str]) -> bool {
    parts.iter().any(|part| text.contains(part))
}

/// The web status in an error such as "failed (401): ...", "failed (HTTP 401): ..." or "rejected with HTTP 401".
fn web_status(text: &str) -> Option<u16> {
    ["failed (", "rejected (", "rejected with "].iter().find_map(|marker| {
        let rest = text.split_once(marker)?.1;
        rest.strip_prefix("http ").unwrap_or(rest).get(..3)?.parse().ok()
    })
}

/// An answer, or pasted text, that is cut off or is something else.
fn is_unreadable(text: &str) -> bool {
    has_any(
        text,
        &[
            "expected cpace1-hello-answer",
            "invalid autopair answer",
            "missing answer sdp",
            "invalid answer sdp",
            "accept_answer failed",
            "invalid cpace envelope",
            "invalid pake1 envelope",
            "without active",
            "base64 payload",
            "zlib payload",
            "decompressed",
            "pairing payload exceeds",
        ],
    )
}

fn is_bad_address(text: &str) -> bool {
    has_any(
        text,
        &[
            "invalid url",
            "unsupported url scheme",
            "invalid ipv6 host",
            "invalid port",
            "empty host in url",
            "invalid tls server name",
            "base url must use https",
        ],
    )
}

fn is_unreachable(text: &str) -> bool {
    has_any(
        text,
        &[
            "timed out connecting",
            "could not connect",
            "tls error",
            "tls handshake",
            "tls config",
            "http request",
            "http body",
            "http handshake",
            "sse ",
        ],
    )
}

/// Errors that mean the same thing in every way to connect, seen from the device that joins.
fn shared_pairing_words(text: &str) -> Option<&'static str> {
    Some(if text.starts_with("security:") {
        "The other device's security code has changed, so AutoYou Connect stopped. Check with its owner, then connect another way, \
         such as with an invite link."
    } else if text.contains("state storage failed") {
        CANNOT_SAVE
    } else if text.contains("csprng") {
        NO_SECURE_KEY
    } else if has_any(text, &["rate limited", "rate_limited", "too many"]) || web_status(text) == Some(429) {
        TOO_MANY_TRIES
    } else if text.contains("refuses unencrypted") {
        "Local Pair needs a password. Enter the other device's password, or set one there first if it has none."
    } else if has_any(text, &["requires secure or secure professional", "needs secure or secure professional"]) {
        "The other device isn't set to ask for a password. Choose Secure there and set a password, then enter it here."
    } else if text.contains("factory password") {
        "The password that AutoYou came with isn't safe to use here. Set a new one on the other device, then try again."
    } else if has_any(text, &["password is required", "envelope required", "requires cpace", "needs the secure handshake"]) {
        "Enter the password of the other device, then try again."
    } else if has_any(text, &["password is not set", "password not configured"]) {
        "The other device has no password yet. Set one there, then enter it here."
    } else if has_any(text, &["totp not configured", "invalid host totp secret", "set up an authenticator code"]) {
        "The other device isn't ready for 6-digit codes. Set up an authenticator app there, or choose Secure there."
    } else if text.contains("authenticator code") {
        "The 6-digit code is missing, wrong or already used. Enter the newest one from the other device's authenticator app."
    } else if has_any(text, &["expired cpace hello", "missing cpace session"]) {
        "That took too long. Try again."
    } else if has_any(
        text,
        &[
            "wrong password",
            "incorrect password",
            "password hash mismatch",
            "authentication failed",
            "decryption failed",
            "decrypt failed",
        ],
    ) {
        PASSWORD_REFUSED
    } else if text.contains("unreadable_request") {
        REQUEST_REFUSED
    } else if has_any(text, &["webrtc connection timed out", "webrtc error", "data channel", "chat channel", "peer driver"]) {
        COULD_NOT_CONNECT
    } else if has_any(text, &["udp bind", "local_addr failed"]) {
        NO_USABLE_NETWORK
    } else {
        return None;
    })
}

fn auto_pair_words(text: &str) -> &'static str {
    if is_unreadable(text) {
        "That isn't the full reply for this step. Begin again, and copy all of each reply from the other device."
    } else {
        "That didn't work. Begin again, and copy all of each reply from the other device."
    }
}

/// This device refused text that came from the other device.
fn refused_paste_words(text: &str) -> &'static str {
    if text.contains("rate limited") {
        TOO_MANY_TRIES
    } else if text.contains("password is not set") {
        "This device has no password yet. Set one under Password for this device, then paste the text again."
    } else if has_any(text, &["totp not configured", "invalid host totp secret"]) {
        "This device asks for a 6-digit code, but has no authenticator app yet. Set one up under Sharing, or choose Secure."
    } else if text.contains("authenticator code") {
        "The 6-digit code from the other device is missing, wrong or already used. Enter the newest one there and begin again."
    } else if has_any(text, &["expired cpace hello", "missing cpace session"]) {
        "That text is too old, or a step was skipped. Begin again on the other device."
    } else if has_any(text, &["envelope required", "requires cpace"]) {
        "The other device didn't use a password. Enter this device's password there, then begin again."
    } else if has_any(text, &["wrong password", "password hash mismatch", "decrypt failed"]) {
        "The password entered on the other device is wrong. Enter this device's password there, then begin again."
    } else if text.starts_with("bad request") {
        "That isn't the full text from the other device. Copy all of it, then paste it again."
    } else {
        "This device couldn't make a reply. Begin again on the other device."
    }
}

/// Peer Link has a key instead of a password, so most of the shared words would be wrong here.
fn peer_link_words(text: &str) -> &'static str {
    if text.contains("csprng") {
        NO_SECURE_KEY
    } else if text.starts_with("webrtc setup failed") {
        if has_any(text, &["udp bind", "local_addr failed"]) {
            NO_USABLE_NETWORK
        } else if has_any(text, &["data channel", "peer driver", "timed out"]) {
            COULD_NOT_CONNECT
        } else {
            // It failed before the two devices tried to reach each other.
            "The connection couldn't start. Make a new invitation, then try again."
        }
    } else if text.starts_with("the other device declined") {
        "The other device declined the invitation. Check with its owner, then make a new one."
    } else if text.contains("has expired") {
        "This invitation has expired. Make a new one, then try again."
    } else if text.contains("not active yet") {
        "The clocks of the two devices don't match. Set the right time on both, then make a new invitation."
    } else if text.contains("already been used") {
        "This invitation was already used. Make a new one, then try again."
    } else if text.contains("belongs to a different invitation") {
        "That reply is for another invitation. Make a new invitation here, then paste its reply."
    } else if text.contains("key does not match") {
        "That key doesn't match. Use the same Peer Link key on both devices, and copy all of the text."
    } else if text.contains("peer link key is required") {
        PEER_LINK_KEY_INCOMPLETE
    } else if has_any(
        text,
        &[
            "too large",
            "paste a complete",
            "not a secure peer link",
            "truncated",
            "block length",
            "unable to decode",
            "unable to decompress",
            "not a valid envelope",
        ],
    ) {
        PEER_LINK_TEXT_INCOMPLETE
    } else {
        // The key was right, so the text arrived whole: the other app wrote something this one can't use.
        "AutoYou Connect couldn't use that Peer Link text. Update AutoYou on both devices, then make a new invitation."
    }
}

fn local_pair_words(text: &str) -> &'static str {
    let status = web_status(text);
    if text.contains("bind failed") {
        if has_any(text, &["address already in use", "only one usage of each socket address"]) {
            "Another app already uses that port. Choose another one, or use port 0 for any free port."
        } else {
            "Local Pair couldn't use that address and port. Use 0.0.0.0:0 to let this device choose."
        }
    } else if is_bad_address(text) {
        "That address isn't right. Enter it like http://192.168.1.25:8001."
    } else if status == Some(401) {
        PASSWORD_REFUSED
    } else if matches!(status, Some(404 | 405)) || is_unreadable(text) {
        "Local Pair didn't answer at that address. Check the address, and that Local Pair is on there."
    } else if status.is_some_and(|code| code >= 500) {
        "The other device had a problem. Try again in a minute. If it happens again, restart AutoYou there."
    } else if is_unreachable(text) {
        "Couldn't reach the other device. Check its address, and that both devices are on the same network."
    } else {
        "Local Pair didn't work. Check that it's on and that AutoYou is up to date on both devices, then try again."
    }
}

fn telegram_link_words(text: &str) -> &'static str {
    let status = web_status(text);
    if text.contains("invalid telegram bot token") || matches!(status, Some(401 | 404)) {
        "Telegram didn't accept that bot token. Copy all of it from @BotFather, then try again."
    } else if has_any(text, &["invalid computer bot", "invalid target bot"]) {
        "Enter the other device's bot name, for example @my_computer_bot."
    } else if text.contains("does not have a @username") {
        "That bot has no username yet. Give it one in @BotFather, then try again."
    } else if status == Some(409) {
        "Another app is already using this bot. Make a bot just for this device in @BotFather, then try again."
    } else if matches!(status, Some(400 | 403)) {
        "Telegram couldn't deliver the message. Check the bot name, and turn on Bot-to-Bot Communication Mode for both bots."
    } else if is_bad_address(text) {
        "That Telegram address isn't right. Leave it empty to use the usual one."
    } else if text.contains("timed out waiting for telegram link reply") {
        "The other device didn't answer. Check that Telegram Link is on there and that its bot name is right."
    } else if status.is_some_and(|code| code >= 500) {
        "Telegram had a problem. Try again in a few minutes."
    } else if is_unreachable(text) {
        "Couldn't reach Telegram. Check your internet connection, then try again."
    } else if has_any(text, &["ping reply", "pong json", "unsupported_command"]) {
        ANSWER_NOT_UNDERSTOOD
    } else if is_unreadable(text) {
        // An AutoYou server refuses in place of its answer.
        REQUEST_REFUSED
    } else {
        "Telegram Link didn't work. Check both bots and that AutoYou is up to date on both devices, then try again."
    }
}

fn cloud_pair_words(text: &str) -> &'static str {
    let status = web_status(text);
    if text.contains("invalid cloud computer id") {
        "Enter the 15-character computer ID from your AutoYou account."
    } else if text.contains("changed x25519 public key") {
        "This computer's saved identity has changed. Check with its owner before connecting again."
    } else if has_any(
        text,
        &[
            "oauth exchange failed",
            "oauth response missing",
            "oauth provider error",
            "oauth callback",
            "oauth login timed out",
            "sign-in callback closed",
        ],
    ) {
        "Sign-in didn't finish. Sign in again."
    } else if text.contains("unsupported oauth provider") {
        "Choose Google, Apple or GitHub to sign in."
    } else if text.contains("oauth provider") {
        "Sign-in isn't available from your AutoYou account service right now. Refresh and try again."
    } else if text.contains("oauth loopback bind failed") {
        "Sign-in couldn't start on this device. Restart AutoYou Connect, then try again."
    } else if status == Some(401) || has_any(text, &["not signed in", "register client device first", "missing client x25519"]) {
        "Sign in to your AutoYou account again, then try again."
    } else if status == Some(402) {
        "Cloud Pair needs an active AutoYou subscription. Check your AutoYou account, then try again."
    } else if text.contains("requires server_id") {
        "Enter the device ID and server token of this device first."
    } else if is_bad_address(text) {
        "That account address isn't right. Enter it like https://app.autoyou.me."
    } else if text.contains("relay/pair failed") && matches!(status, Some(400 | 403 | 404)) {
        "Your account can't reach that device. Check its device ID, then try again."
    } else if text.contains("timed out waiting for") || (text.contains("relay/pair failed") && matches!(status, Some(503 | 504)))
    {
        "The other device didn't answer. Check that it's online and that Cloud Pair is on there, then try again."
    } else if status.is_some_and(|code| code >= 500) {
        "The AutoYou account service had a problem. Try again in a few minutes."
    } else if text.contains("shared-device credential") {
        "Access to that shared computer changed. Refresh the computer list, or ask the owner to share it again."
    } else if is_unreadable(text) {
        // The other device's refusal comes back in place of its answer.
        REQUEST_REFUSED
    } else if text.contains("http request timed out") {
        "No answer came in time. Check your internet connection and that the other device is online, then try again."
    } else if is_unreachable(text) {
        "Couldn't reach your AutoYou account. Check your internet connection, then try again."
    } else {
        "Cloud Pair didn't work. Check your internet connection, then try again."
    }
}

fn bluetooth_pair_words(text: &str) -> &'static str {
    if has_any(text, &["permission", "unauthorized", "not authorized", "access is denied"]) {
        "AutoYou Connect isn't allowed to use Bluetooth. Allow it in this device's settings, then try again."
    } else if text.contains("powered off") {
        "Bluetooth is off, or this device can't be found over Bluetooth. Turn Bluetooth on, then try again."
    } else if has_any(
        text,
        &[
            "no bluetooth adapter",
            "bluetooth unavailable",
            "bluetooth adapters error",
            "peripheral init failed",
            "scan start failed",
        ],
    ) {
        "Bluetooth isn't available on this device. Check that it's on, or connect another way."
    } else if has_any(text, &["add_service failed", "start_advertising failed", "peripheral runtime"]) {
        "Couldn't turn on Bluetooth Pair. Turn Bluetooth off and on, restart AutoYou Connect, then try again."
    } else if has_any(text, &["not found nearby", "device not found"]) {
        "Couldn't find that device nearby. Move closer, then find nearby devices again."
    } else if text.contains("target is missing") {
        "That device doesn't have Bluetooth Pair on. Turn it on there, or select another device."
    } else if text.contains("timed out waiting for bluetooth pair") {
        "The other device didn't answer. Move closer, check that Bluetooth Pair is on there, then try again."
    } else if is_unreadable(text) {
        // An AutoYou server refuses in place of its answer.
        "The other device didn't accept this. Check that Bluetooth Pair is on there, then check the password and 6-digit code."
    } else if has_any(text, &["protocol version", "frame", "unsupported pairing command"]) {
        ANSWER_NOT_UNDERSTOOD
    } else {
        "Bluetooth Pair didn't work. Keep AutoYou open on both devices and close together, then try again."
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairingSettings {
    #[serde(default)]
    pub security_mode: AutoPairSecurityMode,
    #[serde(default, skip_serializing)]
    pub host_password: String,
    #[serde(default)]
    password_in_store: bool,
    #[serde(default)]
    pub host_totp_secret: Option<String>,
    // Telegram Link
    #[serde(default)]
    pub telegram_host_enabled: bool,
    #[serde(default)]
    pub telegram_host_token: String,
    #[serde(default)]
    pub telegram_api_base: Option<String>,
    #[serde(default = "default_true")]
    pub telegram_allow_new_devices: bool,
    #[serde(default)]
    pub telegram_client_token: String,
    #[serde(default)]
    pub telegram_target_bot: String,
    // Local Pair
    #[serde(default)]
    pub local_host_enabled: bool,
    #[serde(default = "default_local_bind")]
    pub local_host_bind: String,
    // Cloud Pair Host
    #[serde(default)]
    pub cloud_host_enabled: bool,
    #[serde(default)]
    pub cloud_server_id: String,
    #[serde(default)]
    pub cloud_server_token: String,
    // Bluetooth Pair Host
    #[serde(default)]
    pub ble_host_enabled: bool,
    #[serde(default)]
    pub ble_advertise_name: String,
    // Peer Link v3 authenticator key (43-char URL-safe base64)
    #[serde(default)]
    pub peer_link_key: String,
}

fn default_true() -> bool {
    true
}

fn default_local_bind() -> String {
    "0.0.0.0:0".into()
}

impl Default for PairingSettings {
    fn default() -> Self {
        Self {
            security_mode: AutoPairSecurityMode::Secure,
            host_password: String::new(),
            password_in_store: false,
            host_totp_secret: None,
            telegram_host_enabled: false,
            telegram_host_token: String::new(),
            telegram_api_base: None,
            telegram_allow_new_devices: true,
            telegram_client_token: String::new(),
            telegram_target_bot: String::new(),
            local_host_enabled: false,
            local_host_bind: default_local_bind(),
            cloud_host_enabled: false,
            cloud_server_id: String::new(),
            cloud_server_token: String::new(),
            ble_host_enabled: false,
            ble_advertise_name: String::new(),
            peer_link_key: String::new(),
        }
    }
}

/// Android's platform keystore is available from the application context.
type AndroidCredentials = Box<dyn Fn(String, Option<String>) -> Option<String> + Send + Sync>;
static ANDROID_CREDENTIALS: std::sync::OnceLock<AndroidCredentials> = std::sync::OnceLock::new();

pub fn install_android_credentials(callback: AndroidCredentials) {
    let _ = ANDROID_CREDENTIALS.set(callback);
}

fn pairing_password(dir: &Path, value: Option<&str>) -> Result<String, String> {
    use sha2::{Digest, Sha256};
    let canonical = dir.canonicalize().map_err(|e| e.to_string())?;
    let account = crate::files::hex_encode(&Sha256::digest(canonical.as_os_str().as_encoded_bytes()));
    if let Some(root) = std::env::var_os("AUTOYOU_TEST_ROOT") {
        let path = PathBuf::from(root).join(format!("test-credential-{account}"));
        return match value {
            Some(password) => autoyou_connect::auth::store::write_atomic(&path, password.as_bytes())
                .map(|_| String::new())
                .map_err(|e| e.to_string()),
            None => std::fs::read_to_string(path).map_err(|e| e.to_string()),
        };
    }
    if cfg!(test) {
        return Err("Use an isolated test root.".into());
    }
    if cfg!(target_os = "android") {
        return ANDROID_CREDENTIALS
            .get()
            .and_then(|store| store(account, value.map(str::to_owned)))
            .ok_or_else(|| "Android Keystore unavailable".to_string());
    }
    let entry = keyring::Entry::new("me.autoyou.connect.pairing", &account).map_err(|e| e.to_string())?;
    match value {
        Some(password) => entry.set_password(password).map(|_| String::new()).map_err(|e| e.to_string()),
        None => entry.get_password().map_err(|e| e.to_string()),
    }
}

impl PairingSettings {
    pub fn load(dir: &Path) -> Self {
        let mut settings: Self =
            std::fs::read(dir.join("pairing.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        if !settings.host_password.is_empty() {
            // Keep the legacy file intact if the credential store is locked.
            if settings.save(dir).is_err() {
                tracing::warn!("Unlock your credential store to migrate the pairing password");
            }
        } else if settings.password_in_store
            && let Ok(password) = pairing_password(dir, None)
        {
            settings.host_password = password;
        }
        settings
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        if !self.host_password.is_empty() {
            pairing_password(dir, Some(&self.host_password))?;
        }
        let mut public = self.clone();
        public.password_in_store |= !self.host_password.is_empty();
        public.host_password.clear();
        let bytes = serde_json::to_vec_pretty(&public).map_err(|e| e.to_string())?;
        autoyou_connect::auth::store::write_atomic(&dir.join("pairing.json"), &bytes).map_err(|e| e.to_string())
    }
}

enum PendingManualClient {
    Hello { handshake: CPaceClientHandshake, password: Zeroizing<String> },
    Offer(AutoPairClientPending),
}

#[derive(Default, Clone)]
struct CloudLoginStatus {
    pending: bool,
    error: Option<String>,
}

pub struct PairingManager {
    state_dir: PathBuf,
    settings: Mutex<PairingSettings>,
    autopair_host: Arc<AutoPairHost>,
    profile: std::sync::OnceLock<autoyou_connect::ConnectNode>,
    service_generation: std::sync::atomic::AtomicU64,
    telegram_host: tokio::sync::Mutex<Option<TelegramLinkHost>>,
    local_host: tokio::sync::Mutex<Option<LocalPairHost>>,
    cloud_host: tokio::sync::Mutex<Option<CloudPairHost>>,
    #[cfg(not(target_os = "android"))]
    ble_host: tokio::sync::Mutex<Option<BlePeripheralHost>>,
    cloud_client: CloudPairClient,
    cloud_login: Arc<Mutex<CloudLoginStatus>>,
    cloud_login_task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    ble_targets: Mutex<BluetoothTargetStore>,
    manual_client: tokio::sync::Mutex<Option<PendingManualClient>>,
    peer_link: PeerLinkEngine,
    pending_peer_offers: tokio::sync::Mutex<std::collections::HashMap<String, PendingPeerLinkOffer>>,
    last_errors: Mutex<std::collections::BTreeMap<String, String>>,
    pub(crate) loopback_only: bool,
}

impl PairingManager {
    pub fn new(
        state_dir: PathBuf,
        server_name: String,
        server_id: String,
        server_identity_key: String,
        ice_servers: Vec<IceServerSpec>,
        loopback_only: bool,
    ) -> (Arc<Self>, mpsc::Receiver<IncomingPairedSession>) {
        let settings = PairingSettings::load(&state_dir);
        let host_cfg = AutoPairHostConfig {
            server_name,
            server_id,
            server_identity_key,
            security_mode: settings.security_mode,
            password: Zeroizing::new(settings.host_password.clone()),
            totp_secret_base32: settings.host_totp_secret.clone().map(Zeroizing::new),
            ice_servers,
            ice_profile: Some(state_dir.clone()),
            dtls_policy: DtlsPolicy::AutoPrefer13,
            loopback_only,
        };
        let (autopair_host, incoming_rx) = AutoPairHost::new(host_cfg);
        let cloud_state = CloudPairState::load(&state_dir);
        let cloud_client = CloudPairClient::new(state_dir.clone(), cloud_state);
        let ble_targets = BluetoothTargetStore::load(&state_dir);

        let mgr = Arc::new(Self {
            state_dir: state_dir.clone(),
            settings: Mutex::new(settings),
            autopair_host,
            profile: std::sync::OnceLock::new(),
            service_generation: Default::default(),
            telegram_host: tokio::sync::Mutex::new(None),
            local_host: tokio::sync::Mutex::new(None),
            cloud_host: tokio::sync::Mutex::new(None),
            #[cfg(not(target_os = "android"))]
            ble_host: tokio::sync::Mutex::new(None),
            cloud_client,
            cloud_login: Arc::new(Mutex::new(CloudLoginStatus::default())),
            cloud_login_task: tokio::sync::Mutex::new(None),
            ble_targets: Mutex::new(ble_targets),
            manual_client: tokio::sync::Mutex::new(None),
            peer_link: PeerLinkEngine::with_profile(Some(state_dir)),
            pending_peer_offers: tokio::sync::Mutex::new(std::collections::HashMap::new()),
            last_errors: Mutex::new(std::collections::BTreeMap::new()),
            loopback_only,
        });
        (mgr, incoming_rx)
    }

    pub(crate) fn bind_authenticator(&self, node: autoyou_connect::ConnectNode) {
        use autoyou_connect::auth::{store::TotpRecord, totp::TotpSecret};
        // Older profiles sometimes only kept the key in pairing.json.
        let mut settings = lock(&self.settings);
        if let Some(old) = settings.host_totp_secret.as_deref() {
            if node.host().snapshot().totp.is_none()
                && let Ok(secret) = TotpSecret::from_base32(old)
            {
                let _ = node.host().update(|state| {
                    state.totp = Some(TotpRecord { secret_base32: secret.to_base32(), last_step: None });
                    Ok(())
                });
            }
            // Only discard a duplicate. A manually provisioned, different
            // legacy key stays on disk, but cannot supersede the owner's key.
            if let Ok(secret) = TotpSecret::from_base32(old)
                && node.host().snapshot().totp.is_some_and(|r| r.secret_base32 == secret.to_base32())
            {
                settings.host_totp_secret = None;
                if settings.save(&self.state_dir).is_err() {
                    tracing::warn!("Could not remove the old copy of the authenticator key");
                }
            }
        }
        self.autopair_host.update_config(|cfg| cfg.totp_secret_base32 = None);
        let _ = self.profile.set(node.clone());
        self.autopair_host.bind_authenticator(move |code| node.host().consume_authenticator(code).is_ok());
    }

    pub fn sync_host_identity(&self, name: &str, ice_servers: Vec<IceServerSpec>) {
        self.autopair_host.update_config(|c| {
            c.server_name = name.to_string();
            c.ice_servers = ice_servers;
        });
    }

    /// Give the other ways to connect a password that was just chosen for invite links. This never makes
    /// them less strict, and changes nothing when neither a password nor an authenticator code is new.
    pub fn adopt_sharing_password(
        &self,
        asks_code: bool,
        password: Option<&str>,
        totp_secret_b32: Option<&str>,
    ) -> Result<(), ApiError> {
        let current = lock(&self.settings).security_mode;
        let mode = match password {
            None if !asks_code && totp_secret_b32.is_none() => return Ok(()),
            // A new authenticator code also protects ways that already ask for a password.
            None if asks_code && current == AutoPairSecurityMode::Secure => AutoPairSecurityMode::SecureProfessional,
            None => current,
            Some(_) if asks_code || current == AutoPairSecurityMode::SecureProfessional => {
                AutoPairSecurityMode::SecureProfessional
            }
            Some(_) => AutoPairSecurityMode::Secure,
        };
        self.sync_host_security(mode, password, totp_secret_b32)
    }

    pub(crate) fn has_password(&self) -> bool {
        !lock(&self.settings).host_password.is_empty()
    }

    pub fn sync_host_security(
        &self,
        mode: AutoPairSecurityMode,
        password: Option<&str>,
        totp_secret_b32: Option<&str>,
    ) -> Result<(), ApiError> {
        let mut guard = lock(&self.settings);
        let mut next = guard.clone();
        next.security_mode = mode;
        if let Some(pw) = password {
            next.host_password = pw.to_string();
        }
        if self.profile.get().is_none()
            && let Some(totp) = totp_secret_b32
        {
            next.host_totp_secret = (!totp.trim().is_empty()).then(|| totp.trim().to_string());
        }
        next.save(&self.state_dir).map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
        *guard = next;
        let snap = guard.clone();

        self.autopair_host.update_config(|c| {
            c.security_mode = snap.security_mode;
            c.password = Zeroizing::new(snap.host_password);
            c.totp_secret_base32 = snap.host_totp_secret.map(Zeroizing::new);
        });
        Ok(())
    }

    /// Auto-start any configured & enabled Host pairing services (e.g. Telegram Link on boot,
    /// avoiding Audit Finding #1 where Telegram Link stayed dormant after restart!).
    pub async fn start_enabled_host_services(self: &Arc<Self>) {
        let generation = self.service_generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
        let cfg = lock(&self.settings).clone();
        if cfg.telegram_host_enabled && !cfg.telegram_host_token.trim().is_empty() {
            let weak = Arc::downgrade(self);
            tokio::spawn(async move {
                let mut delay = 2;
                while let Some(manager) = weak.upgrade() {
                    if manager.service_generation.load(std::sync::atomic::Ordering::SeqCst) != generation
                        || !lock(&manager.settings).telegram_host_enabled
                        || manager.telegram_host.lock().await.is_some()
                    {
                        break;
                    }
                    if manager.configure_telegram_host(true, None, None, None).await.is_ok() {
                        break;
                    }
                    drop(manager);
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                    delay = (delay * 2).min(60);
                }
            });
        }
        if cfg.local_host_enabled {
            let _ = self.configure_local_host(true, Some(&cfg.local_host_bind)).await;
        }
        if cfg.cloud_host_enabled && !cfg.cloud_server_id.is_empty() && !cfg.cloud_server_token.is_empty() {
            let base = self.cloud_client.state_snapshot().base_url;
            let _ = self.configure_cloud_host(true, Some(&base), Some(&cfg.cloud_server_id), Some(&cfg.cloud_server_token)).await;
        }
        #[cfg(not(target_os = "android"))]
        if cfg.ble_host_enabled {
            let adv = if cfg.ble_advertise_name.trim().is_empty() {
                self.autopair_host.config_snapshot().server_name
            } else {
                cfg.ble_advertise_name.clone()
            };
            let _ = self.configure_ble_host(true, Some(&adv)).await;
        }
    }

    /// Stop all live Host pairing listeners (e.g. when switching to `client`-only role or shutdown).
    pub async fn stop_all_host_services(&self) {
        self.service_generation.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if let Some(tg) = self.telegram_host.lock().await.take() {
            tg.stop();
        }
        self.autopair_host.cancel_local_requests();
        if let Some(loc) = self.local_host.lock().await.take() {
            loc.stop();
        }
        if let Some(cl) = self.cloud_host.lock().await.take() {
            cl.stop();
        }
        #[cfg(not(target_os = "android"))]
        if let Some(ble) = self.ble_host.lock().await.take() {
            ble.stop();
        }
    }

    fn record_error(&self, mode: &str, err: Option<String>) {
        let mut errs = lock(&self.last_errors);
        match err {
            Some(e) => {
                errs.insert(mode.to_string(), e);
            }
            None => {
                errs.remove(mode);
            }
        }
    }

    fn make_rtc_config(&self, ice_urls: &[String]) -> RtcPeerConfig {
        let mut ice_servers = Vec::new();
        if !ice_urls.is_empty() {
            ice_servers.push(IceServerSpec { urls: ice_urls.to_vec(), username: String::new(), credential: String::new() });
        }
        RtcPeerConfig {
            ice_servers,
            local_ice: true,
            ice_profile: Some(self.state_dir.clone()),
            udp_addrs: if self.loopback_only { vec!["127.0.0.1:0".into()] } else { vec!["0.0.0.0:0".into()] },
            dtls_policy: DtlsPolicy::AutoPrefer13,
        }
    }

    // ---------- Status Snapshot ----------

    pub async fn status(&self) -> Value {
        let cfg = lock(&self.settings).clone();
        let host_cfg = self.autopair_host.config_snapshot();
        let tg_live = self.telegram_host.lock().await;
        let loc_live = self.local_host.lock().await;
        let cloud_live = self.cloud_host.lock().await;
        #[cfg(not(target_os = "android"))]
        let advertised_name = self.ble_host.lock().await.as_ref().map(|host| host.advertised_name().to_owned());
        #[cfg(target_os = "android")]
        let advertised_name: Option<String> = None;
        let cloud_st = self.cloud_client.state_snapshot();
        let cloud_login = lock(&self.cloud_login).clone();
        let ble_pins: Vec<Value> = lock(&self.ble_targets)
            .targets
            .values()
            .map(|t| {
                json!({
                    "address": t.address,
                    "device_name": t.device_name,
                    "server_name": t.server_name,
                    "last_paired_ms": t.last_paired_ms,
                })
            })
            .collect();
        let errs = lock(&self.last_errors).clone();

        let tg_devices: Vec<Value> = tg_live
            .as_ref()
            .map(|h| {
                h.snapshot()
                    .devices
                    .values()
                    .map(|d| json!({"bot_id": d.bot_id, "username": d.username, "last_seen_ms": d.last_seen_ms}))
                    .collect()
            })
            .unwrap_or_default();

        json!({
            "dtls": {
                "version": "DTLS 1.3 (RFC 9147, pure Rust str0m + dimpl)",
                "fallback": "DTLS 1.2 auto-sensing",
                "policy": "auto_prefer_13",
            },
            "host_pairing": {
                "security_mode": host_cfg.security_mode.as_str(),
                "password_set": !host_cfg.password.is_empty(),
                "totp_set": self.profile.get().map_or(host_cfg.totp_secret_base32.is_some(), |node| node.host().snapshot().totp.is_some()),
                "totp_verified": self.profile.get().is_some_and(|node| node.host().snapshot().totp.is_some_and(|r| r.last_step.is_some())) ,
            },
            "telegram_link": {
                "host_enabled": cfg.telegram_host_enabled,
                "host_running": tg_live.is_some(),
                "host_bot_username": tg_live.as_ref().map(|h| h.bot_username().to_string()).unwrap_or_default(),
                "allow_new_devices": tg_live.as_ref().map(|h| h.snapshot().allow_new_devices).unwrap_or(cfg.telegram_allow_new_devices),
                "enrolled_devices": tg_devices,
                "pending_requests": tg_live.as_ref().map(|h| h.pending_requests()).unwrap_or_default(),
                "added_usernames": tg_live.as_ref().map(|h| h.snapshot().added_usernames).unwrap_or_default(),
                "policy": tg_live.as_ref().map(|h| {
                    let s = h.snapshot();
                    if !s.allow_new_devices { "listed" } else if s.require_approval { "approve" } else { "anyone" }
                }),
                "api_base": cfg.telegram_api_base,
                "client_target_bot": cfg.telegram_target_bot,
                "client_token_set": !cfg.telegram_client_token.is_empty(),
                "host_token_set": !cfg.telegram_host_token.is_empty(),
                "error": errs.get("telegram_link"),
            },
            "local_pair": {
                "host_enabled": cfg.local_host_enabled,
                "host_running": loc_live.is_some(),
                "host_url": loc_live.as_ref().map(|h| h.url()),
                "bind": cfg.local_host_bind,
                "error": errs.get("local_pair"),
            },
            "cloud_pair": {
                "base_url": cloud_st.base_url,
                "signed_in": cloud_st.is_session_valid(),
                "login_pending": cloud_login.pending,
                "login_error": cloud_login.error,
                "email": cloud_st.user_email,
                "client_device_id": cloud_st.client_device_id,
                "client_public_key": cloud_st.client_keys.as_ref().map(|k| k.public_key.clone()),
                "pinned_servers": cloud_st.pinned_server_keys.keys().cloned().collect::<Vec<_>>(),
                "host_enabled": cfg.cloud_host_enabled,
                "host_running": cloud_live.is_some(),
                "host_connected": cloud_live.as_ref().is_some_and(|h| h.is_connected()),
                "host_server_id": cfg.cloud_server_id,
                "error": errs.get("cloud_pair"),
            },
            "bluetooth_pair": {
                "host_enabled": cfg!(not(target_os = "android")) && cfg.ble_host_enabled,
                "host_running": advertised_name.is_some(),
                "advertised_name": advertised_name.unwrap_or(cfg.ble_advertise_name),
                "pinned_targets": ble_pins,
                "error": errs.get("bluetooth_pair"),
            },
            "peer_link": {
                "key_set": !cfg.peer_link_key.is_empty(),
                "key": cfg.peer_link_key,
                "key_share_url": build_peer_authenticator_share_url(&cfg.peer_link_key),
                "error": errs.get("peer_link"),
            },
        })
    }

    // ---------- Peer Link v3 (Client-to-Client /peerpair & /peerpair_answer) ----------

    pub fn peer_link_key(&self, regenerate: bool, set_key: Option<&str>) -> Result<Value, ApiError> {
        let mut guard = lock(&self.settings);
        if let Some(raw) = set_key.map(str::trim).filter(|s| !s.is_empty()) {
            let extracted = extract_peer_authenticator(raw).ok_or_else(|| ApiError::invalid(PEER_LINK_KEY_INCOMPLETE))?;
            guard.peer_link_key = extracted;
            guard.save(&self.state_dir).map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
        } else if regenerate || guard.peer_link_key.is_empty() {
            let fresh = generate_authenticator().map_err(|e| ApiError::logged("crypto", NO_SECURE_KEY, e))?;
            guard.peer_link_key = fresh;
            guard.save(&self.state_dir).map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
        }
        let key = guard.peer_link_key.clone();
        Ok(json!({
            "key": key,
            "key_share_url": build_peer_authenticator_share_url(&key),
        }))
    }

    pub async fn peer_link_accept(
        &self,
        raw_message: &str,
        authenticator: Option<&str>,
        extra_ice_urls: &[String],
    ) -> Result<Value, ApiError> {
        let raw_message = raw_message.trim();
        if raw_message.is_empty() {
            return Err(ApiError::invalid("Paste the invitation from the other device first."));
        }
        match inspect_peer_link_input(raw_message) {
            Some(pasted) if pasted.command != COMMAND_OFFER => return Err(ApiError::invalid(PEER_LINK_IS_A_REPLY)),
            None if raw_message.starts_with("/otp") || has_any(raw_message, &["ayc1.", "aypap1."]) => {
                return Err(ApiError::invalid(PEER_LINK_IS_ANOTHER_INVITE));
            }
            _ => {}
        }
        let supplied = authenticator.map(str::trim).filter(|s| !s.is_empty());
        let saved = lock(&self.settings).peer_link_key.clone();
        let effective = match supplied {
            Some(s) => s.to_string(),
            None if !saved.is_empty() => saved,
            None => {
                return Err(ApiError::new(
                    "password_required",
                    "Enter the Peer Link key of the other device to use this invitation.",
                ));
            }
        };
        let host_cfg = self.autopair_host.config_snapshot();
        let mut own_ice = host_cfg.ice_servers;
        if !extra_ice_urls.is_empty() {
            own_ice.push(IceServerSpec { urls: extra_ice_urls.to_vec(), username: String::new(), credential: String::new() });
        }
        if own_ice.is_empty() && !self.loopback_only {
            own_ice.push(IceServerSpec {
                urls: vec!["stun:stun.l.google.com:19302".into(), "stun:stun1.l.google.com:19302".into()],
                username: String::new(),
                credential: String::new(),
            });
        }
        let accepted = self
            .peer_link
            .accept_offer(
                raw_message,
                &effective,
                &host_cfg.server_id,
                &host_cfg.server_name,
                &own_ice,
                self.loopback_only,
                self.autopair_host.incoming_sender(),
            )
            .await
            .map_err(|e| ApiError::new("denied", plain_pairing_error(PairingWay::PeerLink, &e.to_string())))?;

        self.record_error("peer_link", None);

        let qr_payload = accepted.share_url.as_deref().unwrap_or(&accepted.reply_command);
        Ok(json!({
            "reply": accepted.reply_command,
            "share_url": accepted.share_url,
            "qr": crate::qr::svg(qr_payload),
            "link_id": accepted.link_id,
            "peer_device_id": accepted.peer_device_id,
            "peer_name": accepted.peer_name,
            "peer_platform": accepted.peer_platform,
            "mode": accepted.mode,
            "capabilities": accepted.capabilities,
        }))
    }

    pub async fn peer_link_offer(&self, authenticator: Option<&str>, ice_urls: &[String]) -> Result<Value, ApiError> {
        let supplied = authenticator.map(str::trim).filter(|s| !s.is_empty());
        let saved = lock(&self.settings).peer_link_key.clone();
        let effective = match supplied {
            Some(s) => Some(s.to_string()),
            None if !saved.is_empty() => Some(saved),
            None => None,
        };
        let host_cfg = self.autopair_host.config_snapshot();
        let mut own_ice = host_cfg.ice_servers;
        if !ice_urls.is_empty() {
            own_ice.push(IceServerSpec { urls: ice_urls.to_vec(), username: String::new(), credential: String::new() });
        }
        if own_ice.is_empty() && !self.loopback_only {
            own_ice.push(IceServerSpec {
                urls: vec!["stun:stun.l.google.com:19302".into(), "stun:stun1.l.google.com:19302".into()],
                username: String::new(),
                credential: String::new(),
            });
        }
        let created = self
            .peer_link
            .offer(effective.as_deref(), &host_cfg.server_id, &host_cfg.server_name, &own_ice, self.loopback_only)
            .await
            .map_err(|e| ApiError::new("invalid", plain_pairing_error(PairingWay::PeerLink, &e.to_string())))?;

        {
            let mut guard = lock(&self.settings);
            if guard.peer_link_key != created.authenticator {
                guard.peer_link_key = created.authenticator.clone();
                let _ = guard.save(&self.state_dir);
            }
        }
        {
            let mut offers = self.pending_peer_offers.lock().await;
            let now = now_epoch_secs();
            offers.retain(|_, p| !p.peer.is_closed() && p.expires_at >= now - 60);
            while offers.len() >= 8 {
                if let Some(oldest_key) = offers.iter().min_by_key(|(_, p)| p.expires_at).map(|(k, _)| k.clone()) {
                    if let Some(old) = offers.remove(&oldest_key) {
                        old.peer.close();
                    }
                } else {
                    break;
                }
            }
            offers.insert(created.invitation_id.clone(), created.pending);
        }
        let qr_payload = created.share_url.as_deref().unwrap_or(&created.command);
        Ok(json!({
            "command": created.command,
            "share_url": created.share_url,
            "qr": crate::qr::svg(qr_payload),
            "authenticator": created.authenticator,
            "key_share_url": created.key_share_url,
            "invitation_id": created.invitation_id,
        }))
    }

    pub async fn peer_link_complete(&self, answer_raw: &str) -> Result<AutoPairClientResult, ApiError> {
        let trimmed = answer_raw.trim();
        if trimmed.is_empty() {
            return Err(ApiError::invalid("Paste the reply from the other device first."));
        }
        let pasted = inspect_peer_link_input(trimmed);
        if pasted.as_ref().is_some_and(|pasted| pasted.command == COMMAND_OFFER) {
            return Err(ApiError::invalid(PEER_LINK_IS_AN_INVITATION));
        }
        let pasted = pasted.map(|info| info.invitation_id);
        let mut offers = self.pending_peer_offers.lock().await;
        let now = now_epoch_secs();
        offers.retain(|_, p| !p.peer.is_closed() && p.expires_at >= now - 60);
        if offers.is_empty() {
            return Err(ApiError::invalid(
                "No invitation is waiting for a reply. It may have expired. Make a new one and send it to the other device.",
            ));
        }

        // Match the reply to its exact invitation_id so retrying a paste or having created
        // a second invitation never loses or destroys a valid pending offer!
        let matched_key = pasted
            .clone()
            .filter(|id| offers.contains_key(id))
            .or_else(|| (offers.len() == 1).then(|| offers.keys().next().cloned()).flatten())
            .ok_or_else(|| {
                ApiError::invalid(if pasted.is_some() {
                    "That reply is for another invitation. Make a new invitation here, then paste its reply."
                } else {
                    PEER_LINK_TEXT_INCOMPLETE
                })
            })?;

        // Validate & decrypt while borrowing the pending offer â€” keep it intact if the paste was wrong!
        let parsed = {
            let pending = offers.get(&matched_key).expect("matched pending offer");
            PeerPairCodec::parse_answer_text(
                trimmed,
                &pending.authenticator,
                Some(&pending.invitation_id),
                Some(&pending.offer_nonce),
            )
            .map_err(|e| ApiError::new("denied", plain_pairing_error(PairingWay::PeerLink, &e.to_string())))?
        };

        let pending = offers.remove(&matched_key).expect("remove matched pending offer");
        drop(offers);

        let answer = match parsed {
            PeerAnswerResult::Rejected(reason) => {
                pending.peer.close();
                let declined = format!("The other device declined: {reason}");
                return Err(ApiError::new("denied", plain_pairing_error(PairingWay::PeerLink, &declined)));
            }
            PeerAnswerResult::Accepted(env) => *env,
        };

        PeerLinkEngine::complete_parsed_answer(answer, pending, Duration::from_secs(30))
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::PeerLink, &e.to_string())))
    }

    // ---------- Mode 2: Auto Pair (Copy-Paste) ----------

    pub async fn autopair_host_handle(&self, raw_command: &str, sender_key: &str) -> Result<String, ApiError> {
        let sender = if sender_key.trim().is_empty() { "manual:paste" } else { sender_key.trim() };
        self.autopair_host
            .handle_command(sender, raw_command, "auto_pair", false)
            .await
            .map_err(|e| ApiError::new("denied", plain_pairing_error(PairingWay::AutoPairReply, &e.to_string())))
    }

    pub async fn autopair_client_hello(&self, password: &str, totp: Option<&str>) -> Result<String, ApiError> {
        let (cmd, hs) = AutoPairClient::start_hello(password, totp, None)
            .map_err(|e| ApiError::logged("invalid", "That didn't start. Check the password, then try again.", e))?;
        let mut state = self.manual_client.lock().await;
        if let Some(PendingManualClient::Offer(old)) = state.take() {
            old.peer.close();
        }
        *state = Some(PendingManualClient::Hello { handshake: hs, password: Zeroizing::new(password.to_string()) });
        Ok(cmd)
    }

    pub async fn autopair_client_cancel(&self) {
        if let Some(PendingManualClient::Offer(old)) = self.manual_client.lock().await.take() {
            old.peer.close();
        }
    }

    pub async fn autopair_client_offer(
        &self,
        hello_answer: Option<&str>,
        security_mode: AutoPairSecurityMode,
        password: &str,
        totp: Option<&str>,
        ice_urls: &[String],
    ) -> Result<String, ApiError> {
        let rtc_cfg = self.make_rtc_config(ice_urls);
        let mut guard = self.manual_client.lock().await;
        // A missing first reply must not silently replace an exchange in progress
        // with an unrelated direct offer. Keep direct starts for compatible clients.
        let reply = hello_answer.unwrap_or_default().trim();
        let (offer_cmd, pending) = match guard.as_ref() {
            Some(PendingManualClient::Hello { handshake, password: original }) => {
                if reply.is_empty() {
                    return Err(ApiError::invalid("Paste the first reply before making the second text."));
                }
                if !password.is_empty() && password != original.as_str() {
                    return Err(ApiError::invalid("The password changed. Start over to use it."));
                }
                AutoPairClient::finish_hello_and_build_offer(reply, handshake, original, &rtc_cfg)
                    .await
                    .map_err(|e| ApiError::new("denied", plain_pairing_error(PairingWay::AutoPair, &e)))?
            }
            Some(PendingManualClient::Offer(_)) => {
                return Err(ApiError::invalid("Paste the final reply and select Connect, or start over."));
            }
            None if !reply.is_empty() => {
                return Err(ApiError::invalid("Make the first text on this device before pasting its reply."));
            }
            None => AutoPairClient::build_direct_offer(security_mode, password, totp, &rtc_cfg)
                .await
                .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::AutoPair, &e)))?,
        };
        *guard = Some(PendingManualClient::Offer(pending));
        Ok(offer_cmd)
    }

    pub async fn autopair_client_complete(&self, answer_raw: &str) -> Result<AutoPairClientResult, ApiError> {
        let mut guard = self.manual_client.lock().await;
        let Some(PendingManualClient::Offer(pending)) = guard.as_ref() else {
            return Err(ApiError::invalid("Make the second text and send it to the other device, then paste its reply here."));
        };
        if !pending.accepts_answer(answer_raw) {
            return Err(ApiError::invalid("Paste the reply to the second text, then select Connect."));
        }
        let Some(PendingManualClient::Offer(pending)) = guard.take() else { unreachable!() };
        drop(guard);
        AutoPairClient::complete_answer(answer_raw, pending, "auto_pair", Duration::from_secs(25))
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::AutoPair, &e)))
    }

    // ---------- Mode 4: Local Pair (LAN HTTP) ----------

    pub fn local_requests(&self) -> Vec<Value> {
        self.autopair_host.pending_local()
    }
    pub fn decide_local(&self, id: &str, approve: bool) -> bool {
        self.autopair_host.decide_local(id, approve)
    }

    pub async fn configure_local_host(&self, enabled: bool, bind: Option<&str>) -> Result<Value, ApiError> {
        let bind_str = {
            let mut guard = lock(&self.settings);
            guard.local_host_enabled = enabled;
            if let Some(b) = bind.map(str::trim).filter(|s| !s.is_empty()) {
                guard.local_host_bind = b.to_string();
            }
            guard.save(&self.state_dir).map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
            guard.local_host_bind.clone()
        };
        self.autopair_host.cancel_local_requests();
        let mut slot = self.local_host.lock().await;
        if let Some(prev) = slot.take() {
            prev.stop();
        }
        if !enabled {
            self.record_error("local_pair", None);
            return Ok(json!({"running": false}));
        }
        let addr: SocketAddr = bind_str
            .parse()
            .map_err(|_| ApiError::invalid("That isn't an address and port. Use 0.0.0.0:0 to let this device choose."))?;
        match LocalPairHost::start(addr, self.autopair_host.clone()).await {
            Ok(host) => {
                let url = host.url();
                *slot = Some(host);
                self.record_error("local_pair", None);
                Ok(json!({"running": true, "url": url}))
            }
            Err(err) => {
                let message = plain_pairing_error(PairingWay::LocalPair, &err);
                self.record_error("local_pair", Some(message.clone()));
                Err(ApiError::new("network", message))
            }
        }
    }

    pub async fn local_pair_connect(
        &self,
        url: &str,
        password: &str,
        totp: Option<&str>,
        security_mode: AutoPairSecurityMode,
        client_id: &str,
        ice_urls: &[String],
    ) -> Result<AutoPairClientResult, ApiError> {
        let rtc_cfg = self.make_rtc_config(ice_urls);
        LocalPairClient::pair(url, password, totp, security_mode, client_id, &rtc_cfg)
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::LocalPair, &e)))
    }

    // ---------- Mode 6: Telegram Link (Bot API 10.0) ----------

    pub async fn configure_telegram_host(
        &self,
        enabled: bool,
        bot_token: Option<&str>,
        api_base: Option<&str>,
        allow_new_devices: Option<bool>,
    ) -> Result<Value, ApiError> {
        let (token, base, allow_new) = {
            let mut guard = lock(&self.settings);
            guard.telegram_host_enabled = enabled;
            if let Some(t) = bot_token.map(str::trim).filter(|s| !s.is_empty()) {
                guard.telegram_host_token = t.to_string();
            }
            if let Some(b) = api_base {
                let trimmed = b.trim();
                guard.telegram_api_base = (!trimmed.is_empty()).then(|| trimmed.to_string());
            }
            if let Some(a) = allow_new_devices {
                guard.telegram_allow_new_devices = a;
            }
            guard.save(&self.state_dir).map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
            (guard.telegram_host_token.clone(), guard.telegram_api_base.clone(), guard.telegram_allow_new_devices)
        };

        let mut slot = self.telegram_host.lock().await;
        if let Some(prev) = slot.take() {
            prev.stop();
        }
        if !enabled {
            self.record_error("telegram_link", None);
            return Ok(json!({"running": false}));
        }
        if token.trim().is_empty() {
            return Err(ApiError::invalid("Enter this device's bot token from @BotFather first."));
        }
        let state_path = self.state_dir.join("telegram_link.json");
        let mut init_state: TelegramLinkHostState =
            std::fs::read(&state_path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        init_state.allow_new_devices = allow_new;
        init_state.api_base = base.clone();

        match TelegramLinkHost::start(&token, base.as_deref(), init_state, Some(state_path), self.autopair_host.clone()).await {
            Ok(host) => {
                let uname = host.bot_username().to_string();
                *slot = Some(host);
                self.record_error("telegram_link", None);
                Ok(json!({"running": true, "bot_username": uname, "allow_new_devices": allow_new}))
            }
            Err(err) => {
                let message = plain_pairing_error(PairingWay::TelegramLink, &err);
                self.record_error("telegram_link", Some(message.clone()));
                Err(ApiError::new("network", message))
            }
        }
    }

    pub async fn telegram_host_revoke(&self, bot: &str) -> Result<bool, ApiError> {
        let slot = self.telegram_host.lock().await;
        if let Some(host) = slot.as_ref() {
            return Ok(host.remove_device(bot));
        }
        Ok(false)
    }

    /// Set who can connect ("approve", "listed", "anyone") or allow a bot by @username.
    pub async fn telegram_host_policy(&self, policy: Option<&str>, add: Option<&str>) -> Result<Value, ApiError> {
        let slot = self.telegram_host.lock().await;
        let host = slot.as_ref().ok_or_else(|| ApiError::invalid("Turn on Telegram Link first."))?;
        if let Some(policy) = policy {
            host.set_policy(policy).map_err(ApiError::invalid)?;
        }
        let added = match add {
            Some(name) => Some(host.add_username(name).map_err(ApiError::invalid)?),
            None => None,
        };
        Ok(json!({"ok": true, "added": added}))
    }

    /// Approve or ignore a device bot that asked to connect.
    pub async fn telegram_host_decide(&self, bot_id: &str, approve: bool) -> Result<(), ApiError> {
        let slot = self.telegram_host.lock().await;
        let done =
            slot.as_ref().is_some_and(|host| if approve { host.approve_device(bot_id) } else { host.dismiss_request(bot_id) });
        if done { Ok(()) } else { Err(ApiError::invalid("That request has expired. Try to connect from that device again.")) }
    }

    pub async fn telegram_client_ping(
        &self,
        device_bot_token: Option<&str>,
        target_bot: Option<&str>,
        api_base: Option<&str>,
    ) -> Result<TelegramPong, ApiError> {
        let (tok, target, base) = self.resolve_telegram_client_creds(device_bot_token, target_bot, api_base)?;
        let cli = TelegramLinkClient::new(&tok, base.as_deref())
            .map_err(|e| ApiError::invalid(plain_pairing_error(PairingWay::TelegramLink, &e)))?;
        cli.ping(&target, Duration::from_secs(20))
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::TelegramLink, &e)))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn telegram_client_connect(
        &self,
        device_bot_token: Option<&str>,
        target_bot: Option<&str>,
        api_base: Option<&str>,
        password: &str,
        totp: Option<&str>,
        security_mode: AutoPairSecurityMode,
        tier: SecurityTier,
        ice_urls: &[String],
    ) -> Result<AutoPairClientResult, ApiError> {
        let (tok, target, base) = self.resolve_telegram_client_creds(device_bot_token, target_bot, api_base)?;
        let cli = TelegramLinkClient::new(&tok, base.as_deref())
            .map_err(|e| ApiError::invalid(plain_pairing_error(PairingWay::TelegramLink, &e)))?;
        let rtc_cfg = self.make_rtc_config(ice_urls);
        cli.pair(&target, password, totp, security_mode, tier, &rtc_cfg, Duration::from_secs(30))
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::TelegramLink, &e)))
    }

    fn resolve_telegram_client_creds(
        &self,
        device_bot_token: Option<&str>,
        target_bot: Option<&str>,
        api_base: Option<&str>,
    ) -> Result<(String, String, Option<String>), ApiError> {
        let mut guard = lock(&self.settings);
        if let Some(t) = device_bot_token.map(str::trim).filter(|s| !s.is_empty()) {
            guard.telegram_client_token = t.to_string();
        }
        if let Some(u) = target_bot.map(normalize_bot_username).filter(|s| !s.is_empty()) {
            guard.telegram_target_bot = u;
        }
        if let Some(b) = api_base {
            let trimmed = b.trim();
            if !trimmed.is_empty() {
                guard.telegram_api_base = Some(trimmed.to_string());
            }
        }
        let _ = guard.save(&self.state_dir);
        let tok = guard.telegram_client_token.clone();
        let target = guard.telegram_target_bot.clone();
        let base = guard.telegram_api_base.clone();
        if tok.is_empty() {
            return Err(ApiError::invalid("Enter this device's bot token from @BotFather first."));
        }
        if target.is_empty() {
            return Err(ApiError::invalid("Enter the other device's bot name, for example @my_computer_bot."));
        }
        Ok((tok, target, base))
    }

    // ---------- Mode 3: AutoYou Cloud Pair ----------

    pub async fn cloud_oauth_providers(&self) -> Result<Value, ApiError> {
        oauth_providers(&self.cloud_client.state_snapshot().base_url)
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::CloudPair, &e)))
    }

    pub async fn cloud_oauth_start(
        &self,
        provider: &str,
        base_url: Option<&str>,
        device_name: String,
    ) -> Result<Value, ApiError> {
        let mut login_task = self.cloud_login_task.lock().await;
        if lock(&self.cloud_login).pending {
            return Err(ApiError::invalid("Sign-in is already open in your browser. Finish it there first."));
        }
        let base = if let Some(b) = base_url.map(str::trim).filter(|s| !s.is_empty()) {
            let b = b.trim_end_matches('/').to_string();
            self.cloud_client
                .update_state(|s| s.base_url = b.clone())
                .map_err(|e| ApiError::logged("invalid", CANNOT_SAVE, e))?;
            b
        } else {
            self.cloud_client.state_snapshot().base_url
        };
        let attempt = start_oauth_login(&base, provider).await.map_err(|e| {
            let message = plain_pairing_error(PairingWay::CloudPair, &e);
            lock(&self.cloud_login).error = Some(message.clone());
            ApiError::invalid(message)
        })?;
        let authorize_url = attempt.authorize_url.clone();
        let code_verifier = attempt.code_verifier.clone();
        let client = self.cloud_client.clone();
        let login = self.cloud_login.clone();
        *lock(&login) = CloudLoginStatus { pending: true, error: None };

        *login_task = Some(tokio::spawn(async move {
            let result = async {
                let auth_code = attempt.code_rx.await.map_err(|_| "OAuth sign-in callback closed".to_string())??;
                client.exchange_oauth_code(&auth_code, &code_verifier).await?;
                client.register_client_device(&device_name).await?;
                Ok::<(), String>(())
            }
            .await;
            *lock(&login) =
                CloudLoginStatus { pending: false, error: result.err().map(|e| plain_pairing_error(PairingWay::CloudPair, &e)) };
        }));

        Ok(json!({"authorize_url": authorize_url, "callback_url": attempt.callback_url}))
    }

    pub async fn cloud_oauth_exchange(&self, auth_code: &str, code_verifier: &str, device_name: &str) -> Result<Value, ApiError> {
        let val = self
            .cloud_client
            .exchange_oauth_code(auth_code, code_verifier)
            .await
            .map_err(|e| ApiError::new("denied", plain_pairing_error(PairingWay::CloudPair, &e)))?;
        self.cloud_client
            .register_client_device(device_name)
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::CloudPair, &e)))?;
        Ok(val)
    }

    pub async fn cloud_logout(&self) -> Result<(), ApiError> {
        let mut login_task = self.cloud_login_task.lock().await;
        if let Some(task) = login_task.take() {
            task.abort();
            let _ = task.await;
        }
        *lock(&self.cloud_login) = CloudLoginStatus::default();
        self.cloud_client.logout().await.map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::CloudPair, &e)))
    }

    pub async fn cloud_devices(&self) -> Result<Value, ApiError> {
        self.cloud_client
            .list_devices()
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::CloudPair, &e)))
    }

    pub async fn cloud_shared_devices(&self) -> Result<Value, ApiError> {
        self.cloud_client
            .list_shared_devices()
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::CloudPair, &e)))
    }

    pub async fn cloud_subscription(&self) -> Result<Value, ApiError> {
        self.cloud_client
            .subscription_status()
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::CloudPair, &e)))
    }

    pub async fn configure_cloud_host(
        &self,
        enabled: bool,
        base_url: Option<&str>,
        server_id: Option<&str>,
        server_token: Option<&str>,
    ) -> Result<Value, ApiError> {
        let (base, sid, tok) = {
            if let Some(b) = base_url.map(str::trim).filter(|s| !s.is_empty()) {
                let _ = self.cloud_client.update_state(|s| s.base_url = b.trim_end_matches('/').to_string());
            }
            let mut guard = lock(&self.settings);
            guard.cloud_host_enabled = enabled;
            if let Some(s) = server_id.map(str::trim).filter(|v| !v.is_empty()) {
                guard.cloud_server_id = s.to_string();
            }
            if let Some(t) = server_token.map(str::trim).filter(|v| !v.is_empty()) {
                guard.cloud_server_token = t.to_string();
            }
            guard.save(&self.state_dir).map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
            (self.cloud_client.state_snapshot().base_url, guard.cloud_server_id.clone(), guard.cloud_server_token.clone())
        };

        let mut slot = self.cloud_host.lock().await;
        if let Some(prev) = slot.take() {
            prev.stop();
        }
        if !enabled {
            self.record_error("cloud_pair", None);
            return Ok(json!({"running": false}));
        }
        match CloudPairHost::start(&base, &sid, &tok, self.autopair_host.clone()) {
            Ok(host) => {
                *slot = Some(host);
                self.record_error("cloud_pair", None);
                Ok(json!({"running": true, "server_id": sid}))
            }
            Err(err) => {
                let message = plain_pairing_error(PairingWay::CloudPair, &err);
                self.record_error("cloud_pair", Some(message.clone()));
                Err(ApiError::new("network", message))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn cloud_pair_connect(
        &self,
        server_device_id: &str,
        password: &str,
        totp: Option<&str>,
        grant_id: Option<&str>,
        security_mode: AutoPairSecurityMode,
        tier: SecurityTier,
        ice_urls: &[String],
    ) -> Result<AutoPairClientResult, ApiError> {
        let resolved_pw = if let Some(gid) = grant_id.map(str::trim).filter(|s| !s.is_empty()) {
            self.cloud_client
                .derive_shared_device_password(gid, server_device_id)
                .await
                .map_err(|e| ApiError::new("denied", plain_pairing_error(PairingWay::CloudPair, &e)))?
        } else {
            password.to_string()
        };
        // Shared access always uses the account service's Secure / Tier A profile.
        let shared = grant_id.is_some_and(|id| !id.trim().is_empty());
        let (security_mode, tier, totp) =
            if shared { (AutoPairSecurityMode::Secure, SecurityTier::TierA, None) } else { (security_mode, tier, totp) };
        let rtc_cfg = self.make_rtc_config(ice_urls);
        self.cloud_client
            .pair_with_device(server_device_id, &resolved_pw, totp, security_mode, tier, rtc_cfg, Duration::from_secs(30))
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::CloudPair, &e)))
    }

    // ---------- Mode 5: Bluetooth Pair (BLE GATT) ----------

    #[cfg(not(target_os = "android"))]
    pub async fn configure_ble_host(&self, enabled: bool, advertise_name: Option<&str>) -> Result<Value, ApiError> {
        let adv = {
            let mut guard = lock(&self.settings);
            guard.ble_host_enabled = enabled;
            if let Some(n) = advertise_name.map(str::trim).filter(|s| !s.is_empty()) {
                guard.ble_advertise_name = n.to_string();
            } else if guard.ble_advertise_name.is_empty() {
                guard.ble_advertise_name = format!("AutoYou {}", self.autopair_host.config_snapshot().server_name);
            }
            guard.save(&self.state_dir).map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
            guard.ble_advertise_name.clone()
        };

        let mut slot = self.ble_host.lock().await;
        if let Some(prev) = slot.take() {
            prev.stop();
        }
        if !enabled {
            self.record_error("bluetooth_pair", None);
            return Ok(json!({"running": false}));
        }
        match BlePeripheralHost::start(&adv, self.autopair_host.clone()).await {
            Ok(host) => {
                *slot = Some(host);
                self.record_error("bluetooth_pair", None);
                Ok(json!({"running": true, "advertised_name": adv}))
            }
            Err(err) => {
                let message = plain_pairing_error(PairingWay::BluetoothPair, &err);
                self.record_error("bluetooth_pair", Some(message.clone()));
                Err(ApiError::new("network", message))
            }
        }
    }

    #[cfg(not(target_os = "android"))]
    pub async fn ble_scan(&self, seconds: u64) -> Result<Vec<DiscoveredBleTarget>, ApiError> {
        BtleplugClient::scan(Duration::from_secs(seconds.clamp(1, 15)))
            .await
            .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::BluetoothPair, &e)))
    }

    pub fn ble_forget_target(&self, address: &str) -> Result<bool, ApiError> {
        let mut guard = lock(&self.ble_targets);
        let removed = guard.targets.remove(&address.trim().to_ascii_lowercase()).is_some();
        if removed {
            guard.save(&self.state_dir).map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
        }
        Ok(removed)
    }

    #[cfg(not(target_os = "android"))]
    #[allow(clippy::too_many_arguments)]
    pub async fn ble_pair_connect(
        &self,
        target_id: &str,
        target_name: &str,
        client_id: &str,
        password: &str,
        totp: Option<&str>,
        security_mode: AutoPairSecurityMode,
        tier: SecurityTier,
        ice_urls: &[String],
    ) -> Result<AutoPairClientResult, ApiError> {
        let rtc_cfg = self.make_rtc_config(ice_urls);
        let mut pins = lock(&self.ble_targets).clone();
        let res = BluetoothPairClient::pair(
            &BtleplugClient,
            target_id,
            target_name,
            client_id,
            password,
            totp,
            security_mode,
            tier,
            &rtc_cfg,
            Some(&mut pins),
            Duration::from_secs(30),
        )
        .await
        .map_err(|e| ApiError::new("network", plain_pairing_error(PairingWay::BluetoothPair, &e)))?;
        {
            let mut guard = lock(&self.ble_targets);
            *guard = pins;
            let _ = guard.save(&self.state_dir);
        }
        Ok(res)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Errors that the pairing crate really makes, with synthetic addresses, names and ids.
    #[test]
    fn pairing_errors_become_plain_sentences() {
        use PairingWay::*;
        let cases = [
            (LocalPair, "Local Pair /api/autopair rejected (401): CPace decryption failed (wrong password)", PASSWORD_REFUSED),
            (
                LocalPair,
                "Local Pair /api/autopair_hello rejected (401): invalid or replayed authenticator code",
                "The 6-digit code",
            ),
            (LocalPair, "host password is required for Local Pair", "Enter the password of the other device"),
            (LocalPair, "Local Pair /api/autopair_hello rejected (429): rate limited", TOO_MANY_TRIES),
            (
                LocalPair,
                "Local Pair refuses unencrypted Normal mode over non-loopback LAN addresses",
                "Local Pair needs a password",
            ),
            (
                LocalPair,
                "Local Pair refuses the default factory password; set a unique host password first",
                "The password that AutoYou",
            ),
            (LocalPair, "Local Pair bind failed: Address already in use (os error 48)", "Another app already uses that port."),
            (LocalPair, "timed out connecting to 192.0.2.10:8001", "Couldn't reach the other device."),
            (LocalPair, "invalid URL: missing scheme", "That address isn't right."),
            (LocalPair, "Local Pair /api/autopair_hello rejected (404): not found", "Local Pair didn't answer at that address."),
            (TelegramLink, "Telegram getMe failed (HTTP 401): Unauthorized", "Telegram didn't accept that bot token."),
            (TelegramLink, "Telegram Link host error: unreadable_request", REQUEST_REFUSED),
            (TelegramLink, "Telegram sendMessage failed (HTTP 429): Too Many Requests: retry after 5", TOO_MANY_TRIES),
            (TelegramLink, "timed out waiting for Telegram Link reply from @example_bot", "The other device didn't answer."),
            (TelegramLink, "could not connect to api.telegram.org:443: no route to host", "Couldn't reach Telegram."),
            (CloudPair, "Cloud Pair session is not signed in or has expired (7-day max age)", "Sign in to your AutoYou account"),
            (CloudPair, "list devices failed (401): {}", "Sign in to your AutoYou account"),
            (CloudPair, "Cloud Pair /v1/relay/pair failed (503): {}", "The other device didn't answer."),
            (
                CloudPair,
                "SECURITY: server example0computer presented a changed X25519 public key; refusing connection",
                "The other device's security code has changed",
            ),
            (BluetoothPair, "BLE peripheral init failed: PermissionDenied", "AutoYou Connect isn't allowed to use Bluetooth."),
            (BluetoothPair, "Bluetooth adapter is powered off or does not support GATT peripheral mode", "Bluetooth is off"),
            (BluetoothPair, "no Bluetooth adapter found", "Bluetooth isn't available on this device."),
            (
                BluetoothPair,
                "Bluetooth Pair host error: authentication failed: host password is not set",
                "The other device has no password",
            ),
            (AutoPair, "timed out waiting for DTLS 1.3 SCTP data channel", "The two devices couldn't connect"),
            (CloudPair, "timed out waiting for Cloud Pair relay response", "The other device didn't answer."),
            (CloudPair, "Cloud Pair SSE stream closed while waiting for response", "Couldn't reach your AutoYou account."),
            (BluetoothPair, "BLE add_service failed: Failed", "Couldn't turn on Bluetooth Pair."),
            (LocalPair, "failed to generate ECDSA P-256 DTLS certificate: test", "Local Pair didn't work."),
        ];
        for (way, technical, expected) in cases {
            let message = plain_pairing_error(way, technical);
            assert!(message.starts_with(expected), "{technical} became {message}");
        }
    }

    #[test]
    fn an_unreadable_answer_depends_on_the_way_to_connect() {
        let error = "expected cpace1-hello-answer envelope from host";
        assert!(plain_pairing_error(PairingWay::AutoPair, error).starts_with("That isn't the full reply"));
        // These hide why the other side refused, so the words must not blame the app version alone.
        assert_eq!(plain_pairing_error(PairingWay::CloudPair, error), REQUEST_REFUSED);
        assert_eq!(plain_pairing_error(PairingWay::TelegramLink, error), REQUEST_REFUSED);
        assert!(plain_pairing_error(PairingWay::BluetoothPair, error).contains("password and 6-digit code"));
    }

    #[test]
    fn a_refused_paste_speaks_about_this_device() {
        for (technical, expected) in [
            ("authentication failed: host password is not set", "This device has no password yet."),
            ("authentication failed: CPace decryption failed (wrong password)", "The password entered on the other device"),
            ("bad request: unsupported pairing command", "That isn't the full text from the other device."),
            ("rate limited", TOO_MANY_TRIES),
        ] {
            let message = plain_pairing_error(PairingWay::AutoPairReply, technical);
            assert!(message.starts_with(expected), "{technical} became {message}");
        }
    }

    /// Every error the Peer Link code can make, and what a person reads instead.
    #[test]
    fn peer_link_errors_become_plain_sentences() {
        use autoyou_connect_pairing::peer_link::PeerLinkError as E;
        let invalid = |text: &str| E::InvalidPayload(text.into());
        let web = |text: &str| E::WebRtc(text.into());
        let cases = [
            (E::TooLarge, PEER_LINK_TEXT_INCOMPLETE),
            (E::MalformedCommand, PEER_LINK_TEXT_INCOMPLETE),
            (E::InvalidWire, PEER_LINK_TEXT_INCOMPLETE),
            (invalid("The peer message is truncated."), PEER_LINK_TEXT_INCOMPLETE),
            (invalid("Unable to decompress peer payload."), PEER_LINK_TEXT_INCOMPLETE),
            (E::AuthenticatorRequired, PEER_LINK_KEY_INCOMPLETE),
            (E::AuthenticatorMismatch, "That key doesn't match."),
            (E::WrongInvitation, "That reply is for another invitation."),
            (E::ReplayedInvitation, "This invitation was already used."),
            (E::UnsupportedVersion(2), "AutoYou Connect couldn't use that Peer Link text. Update AutoYou"),
            (invalid("Invalid offer: missing field `offer_nonce` at line 1 column 9"), "AutoYou Connect couldn't use"),
            (invalid("The peer invitation contains too many connection helpers."), "AutoYou Connect couldn't use"),
            (invalid("The peer invitation has expired. Generate a new one and try again."), "This invitation has expired."),
            (invalid("The peer invitation is not active yet."), "The clocks of the two devices don't match."),
            (invalid("CSPRNG failed to generate nonce."), NO_SECURE_KEY),
            (invalid("The other device declined: peer policy 7"), "The other device declined the invitation."),
            (web("timed out waiting for peer data channel"), COULD_NOT_CONNECT),
            (web("data channel closed before opening"), COULD_NOT_CONNECT),
            (web("invalid offer SDP: unexpected line"), "The connection couldn't start."),
            (web("udp bind failed: permission denied"), NO_USABLE_NETWORK),
        ];
        for (error, expected) in cases {
            let message = plain_pairing_error(PairingWay::PeerLink, &error.to_string());
            assert!(message.starts_with(expected), "{error} became {message}");
        }
    }

    #[test]
    fn plain_errors_pass_through_and_unknown_ones_stay_hidden() {
        let approve = "Approve this device on your computer first: open its Telegram Link settings and \
                       choose Approve. Then try again.";
        assert_eq!(plain_pairing_error(PairingWay::TelegramLink, approve), approve);
        for way in [
            PairingWay::AutoPairReply,
            PairingWay::AutoPair,
            PairingWay::LocalPair,
            PairingWay::TelegramLink,
            PairingWay::CloudPair,
            PairingWay::BluetoothPair,
            PairingWay::PeerLink,
        ] {
            let message = plain_pairing_error(way, "HKDF expand failed");
            assert!(!message.contains("HKDF") && message.ends_with('.'), "{way:?}: {message}");
        }
    }

    #[tokio::test]
    async fn peer_link_complete_preserves_pending_offers_on_bad_paste_and_matches_by_invitation_id() {
        let dir = std::env::temp_dir().join(format!("ayc-pl-test-{}-{}", std::process::id(), autoyou_connect::wire::now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mgr, _rx) =
            PairingManager::new(dir.clone(), "Synth Host".into(), "synth-host-1".into(), String::new(), Vec::new(), true);
        let offer1 = mgr.peer_link_offer(None, &[]).await.expect("offer1");
        let offer2 = mgr.peer_link_offer(None, &[]).await.expect("offer2");
        let key = offer1["authenticator"].as_str().unwrap().to_string();
        assert_eq!(key, offer2["authenticator"].as_str().unwrap());

        // A malformed paste must NOT wipe the pending offers!
        let err = mgr.peer_link_complete("not a peer reply").await.err().expect("malformed err");
        assert_eq!(err.message, PEER_LINK_TEXT_INCOMPLETE);
        // Our own invitation pasted where the reply belongs keeps the pending offers too.
        let err = mgr.peer_link_complete(offer1["share_url"].as_str().unwrap()).await.err().expect("invitation as reply");
        assert_eq!(err.message, PEER_LINK_IS_AN_INVITATION);

        // Accepting offer1 from a second PairingManager still succeeds even though offer2 was also created!
        let peer_dir = dir.join("peer");
        std::fs::create_dir_all(&peer_dir).unwrap();
        let (peer_mgr, mut peer_rx) =
            PairingManager::new(peer_dir, "Synth Phone".into(), "synth-phone-1".into(), String::new(), Vec::new(), true);
        let accepted =
            peer_mgr.peer_link_accept(offer1["share_url"].as_str().unwrap(), Some(&key), &[]).await.expect("peer accept offer1");
        let reply = accepted["reply"].as_str().unwrap();
        for (text, expected) in [
            (reply, PEER_LINK_IS_A_REPLY),
            ("autoyou-connect://connect#t=ayc1.synthetic", PEER_LINK_IS_ANOTHER_INVITE),
            ("/peerpair v3.cut-off", PEER_LINK_TEXT_INCOMPLETE),
            (" ", "Paste the invitation from the other device first."),
        ] {
            let err = peer_mgr.peer_link_accept(text, Some(&key), &[]).await.expect_err("not a Peer Link invitation");
            assert_eq!(err.message, expected, "{text}");
        }
        let err = peer_mgr.peer_link_complete(reply).await.err().expect("nothing is waiting");
        assert!(err.message.starts_with("No invitation is waiting for a reply."), "{}", err.message);
        let client_res = mgr.peer_link_complete(accepted["share_url"].as_str().unwrap()).await.expect("complete matched offer1");
        let incoming = tokio::time::timeout(Duration::from_secs(10), peer_rx.recv()).await.expect("incoming").expect("session");
        assert_eq!(incoming.pairing_mode, "peer_link");
        client_res.peer.close();
        incoming.peer.close();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
