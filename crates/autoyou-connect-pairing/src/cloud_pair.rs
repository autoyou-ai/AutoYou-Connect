// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AutoYou Cloud Pair (Mode 3 — `app.autoyou.me` + `auth.autoyou.me`)
//! for both **Client** and **Host (Server)** roles.
//!
//! Matches `clients/desktop_runtime/cloud_pair.py`, `AutoYou-Server/shared/shared_device_pairing.py`,
//! and `AutoYou-Server/server.py`:
//! - OAuth PKCE S256 with loopback callback (`http://127.0.0.1:<port>/autoyou-cloud-callback`)
//! - 7-day non-sliding session max age
//! - Persistent X25519 keypair + byte-identical `shared_device_pairing` KDF
//! - TOFU / QR server public-key pinning (refuses changed server keys!)
//! - Client SSE (`/v1/client/events`) + relay (`/v1/relay/pair`) + TURN creds (`/v1/token`, `/v1/turn-creds`)
//! - Server SSE (`/v1/server/events`) + relay response (`/v1/relay/pair/response`) + push (`/v1/server/push-client`)

use crate::autopair::{
    AutoPairClient, AutoPairClientResult, AutoPairHost, AutoPairSecurityMode, SecurityTier, parse_ice_servers_value,
};
use crate::http_client::{http_json, is_loopback_host, open_sse_stream, parse_url};
use autoyou_connect_webrtc::{IceServerSpec, RtcPeerConfig};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use hkdf::Hkdf;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2_11::{Digest, Sha256};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, watch};
use x25519_dalek::{PublicKey, StaticSecret};

pub const DEFAULT_CLOUD_BASE_URL: &str = "https://app.autoyou.me";
pub const DEFAULT_AUTH_BASE_URL: &str = "https://auth.autoyou.me";
pub const SESSION_MAX_AGE_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Keep in sync with account-service SUPPORTED_OAUTH_PROVIDERS and native clients.
pub const OAUTH_PROVIDERS: [&str; 3] = ["google", "apple", "github"];

fn is_cloud_device_id(value: &str) -> bool {
    value.len() == 15 && value.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9'))
}

pub async fn oauth_providers(base_url: &str) -> Result<Value, String> {
    let base = validate_cloud_url(base_url)?;
    let (status, _, value) =
        http_json(Method::GET, &format!("{base}/v1/auth/oauth/providers"), &[], None, Duration::from_secs(15), false).await?;
    if !status.is_success() {
        return Err(format!("OAuth provider discovery failed ({})", status.as_u16()));
    }
    let rows = value.get("providers").and_then(Value::as_array).ok_or("OAuth provider discovery invalid response")?;
    Ok(json!({"providers": OAUTH_PROVIDERS.map(|provider| json!({
        "provider": provider,
        "enabled": rows.iter().any(|row| row["provider"] == provider && row["enabled"] == true),
    }))}))
}

const SHARED_SALT: &[u8] = b"AutoYou Peer Code X25519 v1";
const SHARED_INFO_PREFIX: &str = "AutoYou Peer Link code grant v1";

// ===========================================================================
// Shared-Device X25519 KDF (byte-identical to `shared/shared_device_pairing.py`)
// ===========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedDeviceKeyMaterial {
    pub private_key: String,
    pub public_key: String,
}

pub fn generate_shared_key_material() -> Result<SharedDeviceKeyMaterial, String> {
    let mut priv_bytes = [0u8; 32];
    SystemRandom::new().fill(&mut priv_bytes).map_err(|_| "CSPRNG unavailable".to_string())?;
    let secret = StaticSecret::from(priv_bytes);
    let pub_bytes = PublicKey::from(&secret).to_bytes();
    Ok(SharedDeviceKeyMaterial { private_key: URL_SAFE_NO_PAD.encode(priv_bytes), public_key: URL_SAFE_NO_PAD.encode(pub_bytes) })
}

pub fn is_valid_public_key(value: &str) -> bool {
    let s = value.trim();
    s.len() == 43 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Bind the Peer Code KDF to one `(grant_id, server_device_id, client_device_id)` tuple.
pub fn credential_invitation_id(grant_id: &str, server_device_id: &str, client_device_id: &str) -> Result<String, String> {
    let vals = [grant_id.trim(), server_device_id.trim(), client_device_id.trim()];
    for v in vals {
        if v.len() != 15 || !v.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9')) {
            return Err("invalid shared-device credential context (expected 15-char lowercase alphanumeric IDs)".into());
        }
    }
    let msg = format!("AutoYou Shared Device grant v1\0{}\0{}\0{}", vals[0], vals[1], vals[2]);
    let digest = Sha256::digest(msg.as_bytes());
    let mut raw = [0u8; 16];
    raw.copy_from_slice(&digest[..16]);
    raw[6] = (raw[6] & 0x0F) | 0x50;
    raw[8] = (raw[8] & 0x3F) | 0x80;
    Ok(uuid::Uuid::from_bytes(raw).to_string())
}

/// Derive the shared 256-bit base64url authenticator password matching Python/iOS/Android.
pub fn derive_shared_authenticator(
    private_key_b64: &str,
    own_public_key_b64: &str,
    peer_public_key_b64: &str,
    invitation_id: &str,
) -> Result<String, String> {
    let invitation = uuid::Uuid::parse_str(invitation_id.trim()).map_err(|_| "invalid invitation UUID".to_string())?;
    let priv_vec = URL_SAFE_NO_PAD
        .decode(private_key_b64.trim().trim_end_matches('='))
        .map_err(|_| "invalid private key base64".to_string())?;
    let own_vec = URL_SAFE_NO_PAD
        .decode(own_public_key_b64.trim().trim_end_matches('='))
        .map_err(|_| "invalid own public key base64".to_string())?;
    let peer_vec = URL_SAFE_NO_PAD
        .decode(peer_public_key_b64.trim().trim_end_matches('='))
        .map_err(|_| "invalid peer public key base64".to_string())?;
    if priv_vec.len() != 32 || own_vec.len() != 32 || peer_vec.len() != 32 {
        return Err("invalid shared-device key material lengths".into());
    }
    let mut priv_arr = [0u8; 32];
    priv_arr.copy_from_slice(&priv_vec);
    let mut peer_arr = [0u8; 32];
    peer_arr.copy_from_slice(&peer_vec);

    let secret = StaticSecret::from(priv_arr);
    let actual_pub = PublicKey::from(&secret).to_bytes();
    if actual_pub.as_slice() != own_vec.as_slice() {
        return Err("shared-device private/public key mismatch".into());
    }

    let (first_pub, second_pub) = if own_public_key_b64.trim() <= peer_public_key_b64.trim() {
        (own_public_key_b64.trim(), peer_public_key_b64.trim())
    } else {
        (peer_public_key_b64.trim(), own_public_key_b64.trim())
    };
    let info = format!("{SHARED_INFO_PREFIX}\0{}\0{first_pub}\0{second_pub}", invitation.to_string().to_ascii_lowercase());
    let shared = secret.diffie_hellman(&PublicKey::from(peer_arr));
    let hk = Hkdf::<Sha256>::new(Some(SHARED_SALT), shared.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(info.as_bytes(), &mut okm).map_err(|_| "HKDF expand failed".to_string())?;
    Ok(URL_SAFE_NO_PAD.encode(okm))
}

// ===========================================================================
// Persistent Cloud Pair State (`state_dir/cloud_pair.json`)
// ===========================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudPairState {
    #[serde(default = "default_cloud_base")]
    pub base_url: String,
    #[serde(default = "default_auth_base")]
    pub auth_base_url: String,
    #[serde(default)]
    pub access_token: Option<String>,
    #[serde(default)]
    pub user_email: Option<String>,
    #[serde(default)]
    pub signed_in_at_ms: u64,
    #[serde(default)]
    pub client_device_id: Option<String>,
    #[serde(default)]
    pub client_keys: Option<SharedDeviceKeyMaterial>,
    #[serde(default)]
    pub server_enabled: bool,
    #[serde(default)]
    pub server_device_id: Option<String>,
    #[serde(default)]
    pub server_token: Option<String>,
    #[serde(default)]
    pub server_keys: Option<SharedDeviceKeyMaterial>,
    /// TOFU/QR pinned server X25519 public keys keyed by `server_device_id`.
    #[serde(default)]
    pub pinned_server_keys: BTreeMap<String, String>,
}

fn default_cloud_base() -> String {
    std::env::var("AUTOYOU_CLOUD_BASE_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_CLOUD_BASE_URL.to_string())
}

fn default_auth_base() -> String {
    std::env::var("AUTOYOU_AUTH_BASE_URL")
        .ok()
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_AUTH_BASE_URL.to_string())
}

impl Default for CloudPairState {
    fn default() -> Self {
        Self {
            base_url: default_cloud_base(),
            auth_base_url: default_auth_base(),
            access_token: None,
            user_email: None,
            signed_in_at_ms: 0,
            client_device_id: None,
            client_keys: None,
            server_enabled: false,
            server_device_id: None,
            server_token: None,
            server_keys: None,
            pinned_server_keys: BTreeMap::new(),
        }
    }
}

impl CloudPairState {
    pub fn load(state_dir: &Path) -> Self {
        let mut st: Self = std::fs::read(state_dir.join("cloud_pair.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if st.client_keys.is_none() {
            st.client_keys = generate_shared_key_material().ok();
        }
        if st.server_keys.is_none() {
            st.server_keys = generate_shared_key_material().ok();
        }
        st
    }

    pub fn save(&self, state_dir: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        autoyou_connect_auth::store::write_atomic(&state_dir.join("cloud_pair.json"), &bytes).map_err(|e| e.to_string())
    }

    pub fn is_session_valid(&self) -> bool {
        let Some(tok) = self.access_token.as_deref() else { return false };
        if tok.is_empty() {
            return false;
        }
        if self.signed_in_at_ms == 0 {
            return true;
        }
        autoyou_connect_wire::now_ms().saturating_sub(self.signed_in_at_ms) < SESSION_MAX_AGE_MS
    }

    /// Pin or verify a server's X25519 public key (TOFU on first sight, fail-closed on change!).
    pub fn verify_or_pin_server_key(&mut self, server_id: &str, public_key: &str) -> Result<(), String> {
        let pk = public_key.trim();
        if !is_valid_public_key(pk) {
            return Err("invalid server X25519 public key format".into());
        }
        if let Some(existing) = self.pinned_server_keys.get(server_id) {
            if existing != pk {
                return Err(format!(
                    "SECURITY: server {server_id} presented a changed X25519 public key; refusing connection until explicitly re-pinned"
                ));
            }
        } else {
            self.pinned_server_keys.insert(server_id.to_string(), pk.to_string());
        }
        Ok(())
    }
}

fn validate_cloud_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = parse_url(trimmed)?;
    if !parsed.https && !is_loopback_host(&parsed.host) {
        return Err("Cloud Pair base URL must use HTTPS (HTTP allowed only for loopback tests)".into());
    }
    Ok(trimmed.to_string())
}

// ===========================================================================
// OAuth PKCE S256 Loopback Login
// ===========================================================================

pub struct OAuthLoginAttempt {
    pub authorize_url: String,
    pub callback_url: String,
    pub code_verifier: String,
    pub client_state: String,
    pub code_rx: oneshot::Receiver<Result<String, String>>,
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 3);
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => out.push(b as char),
            _ => {
                use std::fmt::Write as _;
                let _ = write!(&mut out, "%{b:02X}");
            }
        }
    }
    out
}

fn parse_query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == name {
            return Some(percent_decode(v));
        }
    }
    None
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(val) = u8::from_str_radix(&input[i + 1..i + 3], 16) {
                out.push(val);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

/// Start a native OAuth PKCE S256 login flow on a random loopback callback port.
pub async fn start_oauth_login(base_url: &str, provider: &str) -> Result<OAuthLoginAttempt, String> {
    let base = validate_cloud_url(base_url)?;
    let prov = match provider.trim().to_ascii_lowercase().as_str() {
        "google" => "google",
        "apple" => "apple",
        "github" => "github",
        other => return Err(format!("unsupported OAuth provider: {other}")),
    };
    let providers = oauth_providers(&base).await?;
    if !providers["providers"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|row| row["provider"] == prov && row["enabled"] == true))
    {
        return Err("OAuth provider is not available on this account service".into());
    }
    let mut verifier_raw = [0u8; 32];
    let mut state_raw = [0u8; 16];
    let rng = SystemRandom::new();
    rng.fill(&mut verifier_raw).map_err(|_| "CSPRNG error".to_string())?;
    rng.fill(&mut state_raw).map_err(|_| "CSPRNG error".to_string())?;
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_raw);
    let code_challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(code_verifier.as_bytes()));
    let client_state = URL_SAFE_NO_PAD.encode(state_raw);

    let listener = TcpListener::bind("127.0.0.1:0").await.map_err(|e| format!("OAuth loopback bind failed: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let callback_url = format!("http://127.0.0.1:{port}/autoyou-cloud-callback?client_state={}", percent_encode(&client_state));
    let authorize_url = format!(
        "{base}/v1/auth/oauth/{prov}/start?next={}&code_challenge={}&code_challenge_method=S256",
        percent_encode(&callback_url),
        percent_encode(&code_challenge),
    );

    let (tx, rx) = oneshot::channel::<Result<String, String>>();
    let expected_state = client_state.clone();
    tokio::spawn(async move {
        let mut tx = tx;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
        let (callback_tx, mut callback_rx) = tokio::sync::mpsc::channel(1);
        loop {
            let socket = tokio::select! {
                _ = tx.closed() => return,
                result = callback_rx.recv() => {
                    if let Some(result) = result { let _ = tx.send(result); }
                    return;
                }
                result = tokio::time::timeout_at(deadline, listener.accept()) => match result {
                    Ok(Ok((socket, _))) => socket,
                    _ => { let _ = tx.send(Err("OAuth login timed out".into())); return; }
                },
            };
            let callback_tx = callback_tx.clone();
            let expected_state = expected_state.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                    let callback_tx = callback_tx.clone();
                    let expected_state = expected_state.clone();
                    async move {
                        let query = req.uri().query().unwrap_or_default();
                        let state = parse_query_param(query, "client_state").unwrap_or_default();
                        let valid = req.method() == Method::GET
                            && req.uri().path() == "/autoyou-cloud-callback"
                            && state == expected_state;
                        let (status, html) = if !valid {
                            // Unrelated requests (including favicon probes) must not consume sign-in.
                            (
                                StatusCode::BAD_REQUEST,
                                "<h2>Sign-in verification failed</h2><p>Return to the sign-in tab opened by AutoYou Connect.</p>",
                            )
                        } else if let Some(error) =
                            parse_query_param(query, "auth_error").or_else(|| parse_query_param(query, "error"))
                        {
                            let _ = callback_tx.try_send(Err(format!("OAuth provider error: {error}")));
                            (
                                StatusCode::OK,
                                "<h2>Sign-in did not finish</h2><p>Return to AutoYou Connect for details and try again.</p>",
                            )
                        } else if let Some(code) = parse_query_param(query, "auth_code").filter(|s| !s.is_empty()) {
                            let _ = callback_tx.try_send(Ok(code));
                            (
                                StatusCode::OK,
                                "<h2>Sign-in received</h2><p>Return to AutoYou Connect to finish signing in and see your account status. You can close this tab.</p>",
                            )
                        } else {
                            let _ = callback_tx.try_send(Err("OAuth callback missing auth_code".into()));
                            (
                                StatusCode::BAD_REQUEST,
                                "<h2>Sign-in did not finish</h2><p>Return to AutoYou Connect and try again.</p>",
                            )
                        };
                        Ok::<_, Infallible>(Response::builder().status(status)
                            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                            .header(header::CACHE_CONTROL, "no-store")
                            .header("referrer-policy", "no-referrer")
                            .body(Full::new(Bytes::from(format!("<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><title>AutoYou Connect sign-in</title><body>{html}</body></html>"))))
                            .unwrap_or_default())
                    }
                });
                let _ = tokio::time::timeout(
                    Duration::from_secs(10),
                    hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(socket), svc),
                )
                .await;
            });
        }
    });

    Ok(OAuthLoginAttempt { authorize_url, callback_url, code_verifier, client_state, code_rx: rx })
}

// ===========================================================================
// Client-side Cloud Pair
// ===========================================================================

#[derive(Debug, Clone)]
pub struct CloudPairClient {
    state: Arc<Mutex<CloudPairState>>,
    state_dir: PathBuf,
}

impl CloudPairClient {
    pub fn new(state_dir: PathBuf, state: CloudPairState) -> Self {
        Self { state: Arc::new(Mutex::new(state)), state_dir }
    }

    pub fn state_snapshot(&self) -> CloudPairState {
        self.state.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn update_state(&self, f: impl FnOnce(&mut CloudPairState)) -> Result<CloudPairState, String> {
        let mut guard = self.state.lock().unwrap_or_else(|p| p.into_inner());
        f(&mut guard);
        guard.save(&self.state_dir)?;
        Ok(guard.clone())
    }

    fn bearer_header(&self) -> Result<(String, String), String> {
        let st = self.state_snapshot();
        if !st.is_session_valid() {
            return Err("Cloud Pair session is not signed in or has expired (7-day max age)".into());
        }
        let base = validate_cloud_url(&st.base_url)?;
        let tok = st.access_token.unwrap_or_default();
        Ok((base, format!("Bearer {tok}")))
    }

    /// Exchange PKCE `auth_code` + `code_verifier` for a native AutoYou Cloud session token.
    pub async fn exchange_oauth_code(&self, auth_code: &str, code_verifier: &str) -> Result<Value, String> {
        let base = validate_cloud_url(&self.state_snapshot().base_url)?;
        let body = json!({"auth_code": auth_code.trim(), "code_verifier": code_verifier.trim()});
        let (status, _, val) =
            http_json(Method::POST, &format!("{base}/v1/auth/native/session"), &[], Some(&body), Duration::from_secs(20), false)
                .await?;
        if !status.is_success() {
            return Err(format!("Cloud OAuth exchange failed ({}): {val}", status.as_u16()));
        }
        let token = val
            .get("auth_token")
            .or_else(|| val.get("access_token"))
            .or_else(|| val.get("token"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Cloud OAuth response missing auth_token".to_string())?
            .to_string();
        let email =
            val.get("user").and_then(|u| u.get("email")).or_else(|| val.get("email")).and_then(Value::as_str).map(str::to_string);
        self.update_state(|s| {
            s.access_token = Some(token);
            s.user_email = email;
            s.client_device_id = None;
            s.signed_in_at_ms = autoyou_connect_wire::now_ms();
        })?;
        Ok(val)
    }

    pub async fn subscription_status(&self) -> Result<Value, String> {
        let (base, auth) = self.bearer_header()?;
        let (status, _, val) = http_json(
            Method::GET,
            &format!("{base}/v1/subscription/status"),
            &[("Authorization", &auth)],
            None,
            Duration::from_secs(15),
            false,
        )
        .await?;
        if !status.is_success() {
            return Err(format!("subscription status failed ({}): {val}", status.as_u16()));
        }
        Ok(val)
    }

    pub async fn logout(&self) -> Result<(), String> {
        if let Ok((base, auth)) = self.bearer_header() {
            let _ = http_json(
                Method::POST,
                &format!("{base}/v1/auth/logout"),
                &[("Authorization", &auth)],
                Some(&json!({})),
                Duration::from_secs(10),
                false,
            )
            .await;
        }
        self.update_state(|s| {
            s.access_token = None;
            s.user_email = None;
            s.client_device_id = None;
            s.signed_in_at_ms = 0;
        })?;
        Ok(())
    }

    /// Register this Connect app instance as a client device with its persistent X25519 public key.
    pub async fn register_client_device(&self, device_name: &str) -> Result<String, String> {
        let (base, auth) = self.bearer_header()?;
        let keys = match self.state_snapshot().client_keys {
            Some(k) => k,
            None => {
                let k = generate_shared_key_material()?;
                self.update_state(|s| s.client_keys = Some(k.clone()))?;
                k
            }
        };
        let body = json!({
            "deviceName": device_name,
            "publicKey": keys.public_key,
        });
        let (status, _, val) = http_json(
            Method::POST,
            &format!("{base}/v1/devices/client/register"),
            &[("Authorization", &auth)],
            Some(&body),
            Duration::from_secs(15),
            false,
        )
        .await?;
        if !status.is_success() {
            return Err(format!("client device registration failed ({}): {val}", status.as_u16()));
        }
        let dev_id = val
            .get("device_id")
            .or_else(|| val.get("id"))
            .and_then(Value::as_str)
            .filter(|s| is_cloud_device_id(s))
            .ok_or_else(|| "missing device_id in registration response".to_string())?
            .to_string();
        self.update_state(|s| s.client_device_id = Some(dev_id.clone()))?;
        Ok(dev_id)
    }

    pub async fn list_devices(&self) -> Result<Value, String> {
        let (base, auth) = self.bearer_header()?;
        let (status, _, val) = http_json(
            Method::GET,
            &format!("{base}/v1/devices"),
            &[("Authorization", &auth)],
            None,
            Duration::from_secs(15),
            false,
        )
        .await?;
        if !status.is_success() {
            return Err(format!("list devices failed ({}): {val}", status.as_u16()));
        }
        Ok(val)
    }

    pub async fn list_shared_devices(&self) -> Result<Value, String> {
        let (base, auth) = self.bearer_header()?;
        let (status, _, val) = http_json(
            Method::GET,
            &format!("{base}/v1/shared-devices"),
            &[("Authorization", &auth)],
            None,
            Duration::from_secs(15),
            false,
        )
        .await?;
        if !status.is_success() {
            return Err(format!("list shared devices failed ({}): {val}", status.as_u16()));
        }
        Ok(val)
    }

    /// Derive a shared-device CPace password via `/v1/shared-devices/credential` with TOFU server-key pinning.
    pub async fn derive_shared_device_password(&self, grant_id: &str, server_device_id: &str) -> Result<String, String> {
        if !is_cloud_device_id(grant_id) || !is_cloud_device_id(server_device_id) {
            return Err("invalid shared-device credential context".into());
        }
        let (base, auth) = self.bearer_header()?;
        let st = self.state_snapshot();
        let client_id = st.client_device_id.ok_or_else(|| "register client device first".to_string())?;
        let keys = st.client_keys.ok_or_else(|| "missing client X25519 keys".to_string())?;
        let body = json!({
            "serverDeviceId": server_device_id,
            "clientDeviceId": client_id,
        });
        let (status, _, val) = http_json(
            Method::POST,
            &format!("{base}/v1/shared-devices/credential"),
            &[("Authorization", &auth)],
            Some(&body),
            Duration::from_secs(15),
            false,
        )
        .await?;
        if !status.is_success() {
            return Err(format!("shared-device credential failed ({}): {val}", status.as_u16()));
        }
        let resolved_grant = val.get("grant_id").and_then(Value::as_str).unwrap_or_default();
        if val["server_device_id"] != server_device_id
            || val["client_device_id"] != client_id
            || val["client_public_key"] != keys.public_key
            || resolved_grant != grant_id
            || val["security_mode"] != "secure"
            || val["security_tier"] != "A"
        {
            return Err("shared-device credential did not match the requested devices or sharing entry".into());
        }
        let server_pub =
            val.get("server_public_key").and_then(Value::as_str).ok_or_else(|| "missing server_public_key".to_string())?;
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.verify_or_pin_server_key(server_device_id, server_pub)?;
            state.save(&self.state_dir)?;
        }
        let inv_id = credential_invitation_id(grant_id, server_device_id, &client_id)?;
        derive_shared_authenticator(&keys.private_key, &keys.public_key, server_pub, &inv_id)
    }

    /// Fetch ephemeral Cloudflare/AutoYou TURN credentials via `auth.autoyou.me` (`/v1/token` -> `/v1/turn-creds`).
    pub async fn fetch_turn_creds(&self) -> Result<Vec<IceServerSpec>, String> {
        let st = self.state_snapshot();
        let auth_base = validate_cloud_url(&st.auth_base_url)?;
        let (_, bearer) = self.bearer_header()?;
        let (st1, _, tok_val) = http_json(
            Method::POST,
            &format!("{auth_base}/v1/token"),
            &[("Authorization", &bearer)],
            Some(&json!({})),
            Duration::from_secs(12),
            false,
        )
        .await?;
        if !st1.is_success() {
            return Err(format!("TURN token request failed ({})", st1.as_u16()));
        }
        let turn_tok = tok_val
            .get("token")
            .or_else(|| tok_val.get("access_token"))
            .and_then(Value::as_str)
            .ok_or_else(|| "missing token from /v1/token".to_string())?;
        let turn_auth = format!("Bearer {turn_tok}");
        let (st2, _, ice_val) = http_json(
            Method::POST,
            &format!("{auth_base}/v1/turn-creds"),
            &[("Authorization", &turn_auth)],
            Some(&json!({})),
            Duration::from_secs(12),
            false,
        )
        .await?;
        if !st2.is_success() {
            return Err(format!("TURN creds request failed ({})", st2.as_u16()));
        }
        Ok(parse_ice_servers_value(ice_val.get("iceServers").or_else(|| ice_val.get("ice_servers"))))
    }

    /// Relay one AutoPair command to `server_device_id` via `POST /v1/relay/pair` and await its
    /// correlated `relay_response` over `/v1/client/events?device_id=...` SSE (or direct JSON response).
    async fn relay_exchange(
        &self,
        server_device_id: &str,
        command: &str,
        sse_rx: &mut Option<tokio::sync::mpsc::Receiver<crate::http_client::SseEvent>>,
        timeout: Duration,
    ) -> Result<String, String> {
        let (base, auth) = self.bearer_header()?;
        let client_id = self.state_snapshot().client_device_id.ok_or("register client device first")?;
        let cmd_name = extract_relay_command_name(command);
        let body = json!({
            "command": cmd_name,
            "serverDeviceId": server_device_id,
            "clientDeviceId": client_id,
            "payload": command,
        });
        let (status, _, resp) = http_json(
            Method::POST,
            &format!("{base}/v1/relay/pair"),
            &[("Authorization", &auth)],
            Some(&body),
            // The account service can wait up to 45 seconds for the computer.
            timeout.max(Duration::from_secs(50)),
            false,
        )
        .await?;
        if !status.is_success() {
            return Err(format!("Cloud Pair /v1/relay/pair failed ({}): {resp}", status.as_u16()));
        }
        // If relay returned inline synchronous response_payload, use it directly!
        let data = resp.get("data").unwrap_or(&resp);
        if let Some(inline) = data
            .get("autopair_response")
            .or_else(|| data.get("response_payload"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            return Ok(inline.to_string());
        }
        let relay_id = data
            .get("relay_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "Cloud /v1/relay/pair lacked relay_id and response_payload".to_string())?
            .to_string();

        let rx = sse_rx.as_mut().ok_or_else(|| "Cloud Pair client SSE stream not open".to_string())?;
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Some(ev)) => {
                    if let Ok(val) = serde_json::from_str::<Value>(&ev.data) {
                        let ev_rid = val.get("relay_id").and_then(Value::as_str).unwrap_or_default();
                        if ev_rid == relay_id
                            && let Some(payload) =
                                val.get("response_payload").or_else(|| val.get("payload")).and_then(Value::as_str)
                        {
                            return Ok(payload.to_string());
                        }
                    }
                }
                Ok(None) => return Err("Cloud Pair SSE stream closed while waiting for response".into()),
                Err(_) => break,
            }
        }
        Err("timed out waiting for Cloud Pair relay response".into())
    }

    /// Full client-side Cloud Pair (Tier A CPace, Tier B PAKE1, or Normal) over pure-Rust DTLS 1.3 WebRTC!
    #[allow(clippy::too_many_arguments)]
    pub async fn pair_with_device(
        &self,
        server_device_id: &str,
        password: &str,
        totp_code: Option<&str>,
        security_mode: AutoPairSecurityMode,
        tier: SecurityTier,
        mut rtc_cfg: RtcPeerConfig,
        timeout: Duration,
    ) -> Result<AutoPairClientResult, String> {
        if !is_cloud_device_id(server_device_id) {
            return Err("invalid Cloud computer ID (expected 15 lowercase letters or digits)".into());
        }
        let (base, auth) = self.bearer_header()?;
        let client_id = match self.state_snapshot().client_device_id {
            Some(id) => id,
            None => self.register_client_device("AutoYou Connect").await?,
        };

        // Best-effort TURN credentials fetch when not loopback-only.
        if !rtc_cfg.udp_addrs.iter().all(|a| a.starts_with("127.0.0.1:"))
            && let Ok(turn_ice) = self.fetch_turn_creds().await
        {
            rtc_cfg.ice_servers.extend(turn_ice);
        }

        // Open client SSE stream BEFORE posting relay request so responses never race!
        let sse_url = format!("{base}/v1/client/events?device_id={}", percent_encode(&client_id));
        let (sse_status, _, mut sse_rx) =
            open_sse_stream(&sse_url, &[("Authorization", &auth)], Duration::from_secs(15), false).await?;
        if sse_status != StatusCode::OK {
            return Err(format!("Cloud Pair client SSE rejected with HTTP {}", sse_status.as_u16()));
        }

        let (offer_cmd, pending) = if security_mode.needs_password() && tier == SecurityTier::TierA {
            if password.is_empty() {
                return Err("password is required for Secure / Secure Professional Cloud Pair".into());
            }
            let (hello_cmd, hs) = AutoPairClient::start_hello(password, totp_code, None)?;
            let hello_ans = self.relay_exchange(server_device_id, &hello_cmd, &mut sse_rx, timeout).await?;
            AutoPairClient::finish_hello_and_build_offer(&hello_ans, &hs, password, &rtc_cfg).await?
        } else {
            AutoPairClient::build_direct_offer(security_mode, password, totp_code, &rtc_cfg).await?
        };

        let answer_cmd = self.relay_exchange(server_device_id, &offer_cmd, &mut sse_rx, timeout).await?;
        let res = AutoPairClient::complete_answer(&answer_cmd, pending, "cloud_pair", Duration::from_secs(25)).await?;

        // Keep reading trickle `server_push` candidates from SSE in background until peer closes.
        if let Some(mut rx) = sse_rx {
            let peer = res.peer.clone();
            tokio::spawn(async move {
                while !peer.is_closed() {
                    let Some(ev) = rx.recv().await else { break };
                    if ev.event == "server_push"
                        && let Ok(val) = serde_json::from_str::<Value>(&ev.data)
                        && let Some(cands) = val.get("candidates").and_then(Value::as_array)
                    {
                        for c in cands {
                            if let Some(s) = c.as_str().or_else(|| c.get("candidate").and_then(Value::as_str)) {
                                peer.add_remote_candidate(s).await;
                            }
                        }
                    }
                }
            });
        }
        Ok(res)
    }
}

// ===========================================================================
// Host (Server)-side Cloud Pair SSE Relay Listener
// ===========================================================================

/// Live background Cloud Pair Server listener (`GET /v1/server/events` SSE -> `POST /v1/relay/pair/response`).
pub struct CloudPairHost {
    base_url: String,
    server_id: String,
    server_token: String,
    stop_tx: watch::Sender<bool>,
    connected: Arc<std::sync::atomic::AtomicBool>,
}

impl CloudPairHost {
    pub fn start(base_url: &str, server_id: &str, server_token: &str, autopair_host: Arc<AutoPairHost>) -> Result<Self, String> {
        let base = validate_cloud_url(base_url)?;
        if server_id.trim().is_empty() || server_token.trim().is_empty() {
            return Err("Cloud Pair host requires server_id and server_token".into());
        }
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let connected = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let bg_base = base.clone();
        let bg_sid = server_id.trim().to_string();
        let bg_tok = server_token.trim().to_string();
        let bg_conn = connected.clone();

        tokio::spawn(async move {
            let auth_hdr = format!("Bearer {bg_tok}");
            let sse_url = format!("{bg_base}/v1/server/events?server_id={}", percent_encode(&bg_sid));
            let mut backoff_secs = 2u64;

            while !*stop_rx.borrow() {
                let sse_hdrs = [("Authorization", auth_hdr.as_str())];
                let open_res = tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = open_sse_stream(&sse_url, &sse_hdrs, Duration::from_secs(15), false) => res,
                };
                match open_res {
                    Ok((StatusCode::OK, _, Some(mut rx))) => {
                        bg_conn.store(true, std::sync::atomic::Ordering::Release);
                        backoff_secs = 2;
                        loop {
                            let ev = tokio::select! {
                                _ = stop_rx.changed() => None,
                                item = rx.recv() => item,
                            };
                            let Some(ev) = ev else { break };
                            if ev.event == "heartbeat" {
                                continue;
                            }
                            if ev.event == "superseded" || ev.event == "entitlement_changed" {
                                tracing::warn!(event = %ev.event, "Cloud Pair server SSE notified");
                                if ev.event == "superseded" {
                                    bg_conn.store(false, std::sync::atomic::Ordering::Release);
                                    return;
                                }
                                continue;
                            }
                            if let Ok(val) = serde_json::from_str::<Value>(&ev.data)
                                && let Some(relay_id) = val.get("relay_id").and_then(Value::as_str).map(str::to_string)
                                && let Some(raw_payload) = val.get("payload").and_then(Value::as_str)
                            {
                                let payload = compose_relay_command(
                                    val.get("command").and_then(Value::as_str),
                                    raw_payload,
                                    val.get("message").and_then(Value::as_str),
                                );
                                let client_key =
                                    val.get("client_device_id").and_then(Value::as_str).unwrap_or("cloud-client").to_string();
                                let host = autopair_host.clone();
                                let shared_access = val.get("shared_device_auth").is_some();
                                let post_base = bg_base.clone();
                                let post_sid = bg_sid.clone();
                                let post_tok = bg_tok.clone();
                                tokio::spawn(async move {
                                    let sender_key = format!("cloud:{client_key}");
                                    // This host has no shared-session lease/revocation enforcement.
                                    // Never silently treat a cloud sharing grant as the host password.
                                    let response_payload = if shared_access {
                                        "/autopair_error\nShared access to Connect hosts is not supported. Use a Connect invite link.".to_string()
                                    } else {
                                        match host.handle_command(&sender_key, &payload, "cloud_pair", false).await {
                                            Ok(reply) => reply,
                                            Err(err) => format!("/autopair_error\n{err}"),
                                        }
                                    };
                                    let body = json!({
                                        "server_token": post_tok,
                                        "server_id": post_sid,
                                        "relay_id": relay_id,
                                        "response_payload": response_payload,
                                    });
                                    let auth = format!("Bearer {post_tok}");
                                    let _ = http_json(
                                        Method::POST,
                                        &format!("{post_base}/v1/relay/pair/response"),
                                        &[("Authorization", &auth)],
                                        Some(&body),
                                        Duration::from_secs(15),
                                        false,
                                    )
                                    .await;
                                });
                            }
                        }
                        bg_conn.store(false, std::sync::atomic::Ordering::Release);
                    }
                    Ok((status, headers, _)) => {
                        bg_conn.store(false, std::sync::atomic::Ordering::Release);
                        let retry_after = headers
                            .get("retry-after")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse::<u64>().ok())
                            .unwrap_or(backoff_secs)
                            .clamp(2, 120);
                        tracing::debug!(code = status.as_u16(), retry_after, "Cloud Pair server SSE reconnect");
                        tokio::select! {
                            _ = stop_rx.changed() => break,
                            _ = tokio::time::sleep(Duration::from_secs(retry_after)) => {}
                        }
                        backoff_secs = (backoff_secs * 2).min(60);
                    }
                    Err(err) => {
                        bg_conn.store(false, std::sync::atomic::Ordering::Release);
                        tracing::debug!(%err, "Cloud Pair server SSE error");
                        tokio::select! {
                            _ = stop_rx.changed() => break,
                            _ = tokio::time::sleep(Duration::from_secs(backoff_secs)) => {}
                        }
                        backoff_secs = (backoff_secs * 2).min(60);
                    }
                }
            }
            bg_conn.store(false, std::sync::atomic::Ordering::Release);
        });

        Ok(Self {
            base_url: base,
            server_id: server_id.trim().to_string(),
            server_token: server_token.trim().to_string(),
            stop_tx,
            connected,
        })
    }

    pub fn is_connected(&self) -> bool {
        self.connected.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn server_id(&self) -> &str {
        &self.server_id
    }

    /// Push a command (e.g. trickle ICE candidates) to a connected client device via `/v1/server/push-client`.
    pub async fn push_client(&self, client_device_id: &str, command: &str, payload: Value) -> Result<(), String> {
        let auth = format!("Bearer {}", self.server_token);
        let body = json!({
            "server_token": self.server_token,
            "server_id": self.server_id,
            "client_device_id": client_device_id,
            "command": command,
            "payload": payload,
        });
        let (status, _, _) = http_json(
            Method::POST,
            &format!("{}/v1/server/push-client", self.base_url),
            &[("Authorization", &auth)],
            Some(&body),
            Duration::from_secs(15),
            false,
        )
        .await?;
        if !status.is_success() {
            return Err(format!("Cloud push-client failed ({})", status.as_u16()));
        }
        Ok(())
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for CloudPairHost {
    fn drop(&mut self) {
        self.stop();
    }
}

fn extract_relay_command_name(command: &str) -> &str {
    command
        .trim_start()
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().next())
        .filter(|tok| tok.starts_with('/'))
        .unwrap_or("/autopair")
}

/// Rebuilds the `/command\nbody` message a cloud relay event carries, the same
/// way `AutoYou-Server/server.py::_compose_cloud_relay_message` does. The
/// event's `message`, or a `payload` that is already framed, is used only when
/// it is framed for the declared `command`, so the payload cannot change which
/// command runs.
fn compose_relay_command(command: Option<&str>, payload: &str, message: Option<&str>) -> String {
    let command = command.unwrap_or_default().trim().to_ascii_lowercase();
    let framed_for_command = |text: &str| {
        !command.is_empty()
            && (text == command || text.strip_prefix(command.as_str()).is_some_and(|rest| rest.starts_with(['\n', ' '])))
    };
    let message = message.unwrap_or_default().trim_start();
    if framed_for_command(message) {
        return message.to_string();
    }
    let framed_payload = payload.trim_start();
    if framed_for_command(framed_payload) {
        return framed_payload.to_string();
    }
    if command.is_empty() {
        return payload.to_string();
    }
    if payload.is_empty() {
        return command;
    }
    format!("{command}\n{payload}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_device_kdf_is_symmetric_and_pins_server_keys() {
        let inv = credential_invitation_id("abc123456789012", "srv123456789012", "cli123456789012").unwrap();
        assert_eq!(inv.len(), 36);
        let k_client = generate_shared_key_material().unwrap();
        let k_server = generate_shared_key_material().unwrap();
        let pw_c = derive_shared_authenticator(&k_client.private_key, &k_client.public_key, &k_server.public_key, &inv).unwrap();
        let pw_s = derive_shared_authenticator(&k_server.private_key, &k_server.public_key, &k_client.public_key, &inv).unwrap();
        assert_eq!(pw_c, pw_s);

        let mut st = CloudPairState::default();
        assert!(st.verify_or_pin_server_key("srv-1", &k_server.public_key).is_ok());
        assert!(st.verify_or_pin_server_key("srv-1", &k_server.public_key).is_ok());
        // Changed key must fail closed!
        assert!(st.verify_or_pin_server_key("srv-1", &k_client.public_key).is_err());
    }

    #[test]
    fn relay_command_extraction_and_composition_match_account_service() {
        assert_eq!(extract_relay_command_name("/autopair_hello\n{\"v\":1}"), "/autopair_hello");
        assert_eq!(extract_relay_command_name("/autopair\nz:abc"), "/autopair");
        assert_eq!(extract_relay_command_name("  /autopair_status {\"v\":1}"), "/autopair_status");
        assert_eq!(extract_relay_command_name("z:abc"), "/autopair");
        assert_eq!(compose_relay_command(Some("/autopair_hello"), "{\"v\":1}", None), "/autopair_hello\n{\"v\":1}");
        assert_eq!(compose_relay_command(Some("/autopair"), "/autopair\nz:abc", None), "/autopair\nz:abc");
        assert_eq!(compose_relay_command(Some("/autopair_status"), "", None), "/autopair_status");
        assert_eq!(compose_relay_command(None, "raw", None), "raw");

        // Whatever a client sends survives the split into command + payload and back.
        for sent in ["/autopair_hello\n{\"v\":1}", "/autopair\nz:abc", "/autopair_status", "/autopair_status {\"v\":1}"] {
            assert_eq!(compose_relay_command(Some(extract_relay_command_name(sent)), sent, None), sent);
        }
    }

    #[test]
    fn relay_payload_cannot_change_the_declared_command() {
        // A payload framed for another command is treated as the body.
        assert_eq!(compose_relay_command(Some("/autopair"), "/autopair_hello\n{}", None), "/autopair\n/autopair_hello\n{}");
        // A command name prefix is not a frame boundary.
        assert_eq!(compose_relay_command(Some("/autopair"), "/autopair_hello", None), "/autopair\n/autopair_hello");
        // The account service's `message` is used only when framed for the declared command.
        assert_eq!(compose_relay_command(Some("/autopair_hello"), "{}", Some("/autopair_hello\n{}")), "/autopair_hello\n{}");
        assert_eq!(compose_relay_command(Some("/autopair"), "z:abc", Some("/autopair_hello\n{}")), "/autopair\nz:abc");
    }
}
