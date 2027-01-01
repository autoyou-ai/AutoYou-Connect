// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Foreign-language API for AutoYou Connect (UniFFI): Kotlin on Android,
//! Swift on iOS/macOS, Python, and C# through uniffi-bindgen-cs on Windows.
//!
//! All work runs on one library-owned Tokio runtime; the foreign side awaits
//! plain futures, so Kotlin coroutines, Swift `async` and Python `asyncio`
//! all work without knowing about Tokio.
//!
//! Voice/video: native apps use their platform WebRTC stack for capture,
//! codecs and playback, and carry the offer/answer in the session with
//! [`ConnectSession::send_call_event`] (`media_signal`) — no signaling
//! server. Already-encoded frames can also travel on the session's media lane
//! with [`ConnectSession::send_media`].

use autoyou_connect::{
    ConnectError, ConnectNode, Credentials, IrohConfig, NetworkMode, NodeError, NodeOptions, PeerSession, SecurityMode,
    SessionEvent,
    core::SessionRole,
    http::LocalForward,
    wire::{
        MessageType,
        auth::KdfParams,
        call::CallEvent,
        envelope::Envelope,
        media::{Codec, MediaFrame, MediaHeader, MediaKind},
    },
};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

uniffi::setup_scaffolding!();

fn runtime() -> &'static tokio::runtime::Runtime {
    static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("autoyou-connect")
            .enable_all()
            .build()
            .expect("AutoYou Connect runtime")
    })
}

/// Run a future on the library runtime and await it from any executor.
async fn run<T: Send + 'static>(future: impl std::future::Future<Output = T> + Send + 'static) -> Result<T, ConnectFfiError> {
    runtime().spawn(future).await.map_err(|e| ConnectFfiError::Failed { message: e.to_string() })
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum ConnectFfiError {
    #[error("{message}")]
    Failed { message: String },
    #[error("this host requires its share password")]
    PasswordRequired,
    #[error("this host requires an authenticator code")]
    TotpRequired,
    #[error("this device is not paired with the host")]
    NeedsPairing,
    #[error("too many attempts; retry in {retry_after_ms} ms")]
    RateLimited { retry_after_ms: u64 },
}

impl From<NodeError> for ConnectFfiError {
    fn from(error: NodeError) -> Self {
        match error {
            NodeError::Connect(ConnectError::PasswordRequired) => Self::PasswordRequired,
            NodeError::Connect(ConnectError::TotpRequired) => Self::TotpRequired,
            NodeError::Connect(ConnectError::NeedsPairing) => Self::NeedsPairing,
            NodeError::Connect(ConnectError::RateLimited(ms)) => Self::RateLimited { retry_after_ms: ms },
            other => Self::Failed { message: other.to_string() },
        }
    }
}

impl From<ConnectError> for ConnectFfiError {
    fn from(error: ConnectError) -> Self {
        NodeError::Connect(error).into()
    }
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct NodeConfig {
    /// App-private directory (required on Android/iOS).
    pub state_dir: String,
    pub name: String,
    /// `direct`, `public`, `loopback`, or relay URL(s).
    pub network: String,
    pub port: u16,
    /// Accept incoming devices (host role).
    pub accept: bool,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct SessionInfo {
    pub remote_id: String,
    pub peer_name: Option<String>,
    pub transport: String,
    /// `host` (the remote joined us) or `client` (we joined the remote).
    pub role: String,
    pub services: Vec<String>,
    pub rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct MediaPacket {
    /// 1 audio, 2 camera, 3 screen, 4 system audio.
    pub kind: u8,
    /// 1 Opus, 2 H.264, 3 VP8, 4 PCM16.
    pub codec: u8,
    pub keyframe: bool,
    pub source_id: u64,
    pub sequence: u64,
    pub timestamp_us: u64,
    pub duration_us: u32,
    pub width: u16,
    pub height: u16,
    pub channels: u8,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ConnectEvent {
    /// `chat`, `call`, `message`, `media`, `input`, `rtt` or `closed`.
    pub kind: String,
    pub text: Option<String>,
    /// Call event or envelope JSON.
    pub json: Option<String>,
    pub media: Option<MediaPacket>,
    pub rtt_ms: Option<f64>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct PeerInfo {
    pub id: String,
    pub name: Option<String>,
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct HostInfo {
    pub id: String,
    pub name: Option<String>,
    pub services: Vec<String>,
}

fn credentials(password: Option<String>, totp: Option<String>) -> Credentials {
    let mut credentials = match password {
        Some(password) if !password.is_empty() => Credentials::password(&password),
        _ => Credentials::none(),
    };
    if let Some(code) = totp.filter(|c| !c.is_empty()) {
        credentials = credentials.with_totp(&code);
    }
    credentials
}

impl From<autoyou_connect_app::ApiError> for ConnectFfiError {
    fn from(error: autoyou_connect_app::ApiError) -> Self {
        match error.code {
            "password_required" => Self::PasswordRequired,
            "code_required" => Self::TotpRequired,
            "needs_invite" => Self::NeedsPairing,
            _ => Self::Failed { message: error.message },
        }
    }
}

/// The full app engine, as the desktop app runs it: hosting and joining at
/// once, spaces, reconnection, and the same command API as the desktop UI
/// (`state`, `invite`, `preview`, `join`, `chat`, `call`, `open-app`, `share`,
/// `security`, `space`, `permissions`, ...). Commands and results are JSON.
#[derive(uniffi::Object)]
pub struct AppEngine {
    engine: Arc<autoyou_connect_app::Engine>,
    events: tokio::sync::Mutex<tokio::sync::broadcast::Receiver<serde_json::Value>>,
    dashboard: tokio::sync::Mutex<Option<String>>,
}

/// The Android adapter uses a non-exportable Keystore key. Return None on
/// failure, the password on read, or an empty string after a successful write.
#[uniffi::export(callback_interface)]
pub trait AndroidCredentials: Send + Sync {
    fn access(&self, account: String, password: Option<String>) -> Option<String>;
}

#[uniffi::export]
pub fn install_android_credentials(store: Box<dyn AndroidCredentials>) {
    autoyou_connect_app::pairing_manager::install_android_credentials(Box::new(move |account, value| {
        store.access(account, value)
    }));
}

/// Start the app engine in `state_dir` (required on Android and iOS).
/// `network`: `public` (anywhere, the default), `direct`, or relay URL(s).
#[uniffi::export]
pub async fn start_app(state_dir: String, network: String) -> Result<Arc<AppEngine>, ConnectFfiError> {
    let engine = run(async move {
        let mode: NetworkMode = if network.is_empty() {
            NetworkMode::Public
        } else {
            network.parse().map_err(|e: String| ConnectFfiError::Failed { message: e })?
        };
        let platform = autoyou_connect_app::Platform { shell: "mobile", calls_in_browser: false, os: std::env::consts::OS };
        let config = IrohConfig { mode, port: 0, advertise: Vec::new() };
        let dir = (!state_dir.is_empty()).then(|| std::path::PathBuf::from(state_dir));
        autoyou_connect_app::start(dir, Some(config), platform, true).await.map_err(ConnectFfiError::from)
    })
    .await??;
    let events = tokio::sync::Mutex::new(engine.events.subscribe());
    Ok(Arc::new(AppEngine { engine, events, dashboard: tokio::sync::Mutex::new(None) }))
}

#[uniffi::export]
impl AppEngine {
    /// Start (or return) the authenticated `127.0.0.1` loopback UI URL (`#token=...`)
    /// so iOS `WKWebView` and Android `WebView` can render the full Connect UI,
    /// HTTP 206 media streaming, and WebRTC calls with zero duplicate UI code.
    pub async fn start_local_ui(&self) -> Result<String, ConnectFfiError> {
        let mut guard = self.dashboard.lock().await;
        if let Some(url) = guard.as_ref() {
            return Ok(url.clone());
        }
        let engine = self.engine.clone();
        let served = run(async move {
            let listen: std::net::SocketAddr = "127.0.0.1:0".parse().expect("loopback");
            autoyou_connect_app::dashboard::serve(engine, listen).await
        })
        .await??;
        *guard = Some(served.url.clone());
        Ok(served.url)
    }

    /// Set operating role dynamically (`both`, `host`, or `client`).
    pub async fn set_role(&self, role: String) -> Result<(), ConnectFfiError> {
        // Role changes start or stop pairing services. Swift and Kotlin poll
        // this future on their own executors, outside Tokio.
        let engine = self.engine.clone();
        run(async move { engine.set_role(&role) }).await??;
        Ok(())
    }

    /// Send a local file or media item from disk to a peer, space, or AutoYou-Server.
    pub async fn send_file(
        &self,
        conversation: String,
        path: String,
        caption: Option<String>,
    ) -> Result<String, ConnectFfiError> {
        let engine = self.engine.clone();
        let value = run(async move {
            engine
                .send_file_path(
                    &conversation,
                    std::path::PathBuf::from(path),
                    None,
                    None,
                    None,
                    caption.unwrap_or_default(),
                    None,
                )
                .await
        })
        .await??;
        Ok(value.to_string())
    }

    /// Run one command; `body_json` is a JSON object, the result is JSON.
    pub async fn call(&self, command: String, body_json: String) -> Result<String, ConnectFfiError> {
        let body: serde_json::Value = if body_json.trim().is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_str(&body_json).map_err(|e| ConnectFfiError::Failed { message: e.to_string() })?
        };
        let engine = self.engine.clone();
        let result = run(async move { autoyou_connect_app::api::dispatch(&engine, &command, &body).await }).await??;
        Ok(result.to_string())
    }

    /// The next engine event as JSON (`chat`, `call`, `session`, `closed`,
    /// `presence`, `state`, ...). `None` once the engine stops.
    pub async fn next_event(&self) -> Option<String> {
        let mut events = self.events.lock().await;
        match tokio::select! {biased; ()=self.engine.node.stopped()=>return None,event=events.recv()=>event} {
            Ok(event) => Some(event.to_string()),
            // Missed events: the caller reloads `state`.
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => Some(r#"{"type":"state"}"#.into()),
            Err(_) => None,
        }
    }

    pub async fn shutdown(&self) {
        let engine = self.engine.clone();
        let _ = run(async move { engine.node.shutdown().await }).await;
    }
}

/// Start this device's node.
#[uniffi::export]
pub async fn start_node(config: NodeConfig) -> Result<Arc<ConnectNodeHandle>, ConnectFfiError> {
    let node = run(async move {
        let mode: NetworkMode = config.network.parse().map_err(|e: String| ConnectFfiError::Failed { message: e })?;
        let mut options = NodeOptions::named(&config.name);
        options.state_dir = (!config.state_dir.is_empty()).then(|| config.state_dir.clone().into());
        options.network = IrohConfig { mode, port: config.port, advertise: Vec::new() };
        options.accept = config.accept;
        let node = ConnectNode::start(options).await?;
        node.wait_online(Duration::from_secs(10)).await;
        Ok::<_, ConnectFfiError>(node)
    })
    .await??;
    Ok(Arc::new(ConnectNodeHandle { node }))
}

/// Use only a one-shot route from an approved device's active Auto Pair
/// exchange. None means the request was never sent. After dispatch even a
/// timeout is terminal, so callers cannot submit the same offer twice.
#[uniffi::export]
pub async fn exchange_auto_pair(link: String, request: String, cache_dir: String) -> Result<Option<String>, ConnectFfiError> {
    use autoyou_connect::{
        ConnectTicket,
        wire::{ay, now_ms},
    };
    fn invalid() -> ConnectFfiError {
        ConnectFfiError::Failed { message: "Invalid or expired Auto Pair message".into() }
    }
    let invite = ay::parse(&link, "c").map_err(|_| invalid())?;
    let inner = ConnectTicket::decode(&link).map_err(|_| invalid())?;
    let command = ay::parse(&request, "p").map_err(|_| invalid())?;
    if invite.key == "-"
        || inner.security != SecurityMode::Invite
        || inner.name.as_deref() != Some("AutoYou Pairing")
        || inner.expires_at_ms.is_none()
        || inner.expired(now_ms())
        || !inner.services.is_empty()
        || inner.pap.is_some()
        || command.mode != "request"
        || !command.payload.starts_with("/autopair\n")
        || request.len() > 28000
        || !std::path::Path::new(&cache_dir).is_absolute()
    {
        return Err(invalid());
    }
    run(async move {
        let cache = std::env::var_os("AUTOYOU_TEST_ROOT").map(std::path::PathBuf::from).unwrap_or_else(|| cache_dir.into());
        let Ok(dir) = tempfile::Builder::new().prefix("ay-pair-").tempdir_in(cache) else {
            return Ok(None);
        };
        let mut options = NodeOptions::named("AutoYou Pairing Client");
        options.state_dir = Some(dir.path().to_path_buf());
        options.accept = false;
        let mode = if cfg!(test) { NetworkMode::Loopback } else { NetworkMode::Public };
        options.network = IrohConfig { mode, port: 0, advertise: Vec::new() };
        let Ok(node) = ConnectNode::start(options).await else {
            return Ok(None);
        };
        let result = async {
            let credentials = Credentials::none();
            let connect = node.join_quic(&link, &credentials);
            let peer = match tokio::time::timeout(Duration::from_secs(15), connect).await {
                Ok(Ok(session)) => session,
                Err(_) | Ok(Err(NodeError::Transport(_) | NodeError::Connect(ConnectError::Link(_)))) => return Ok(None),
                Ok(Err(e)) => return Err(e.into()),
            };
            let exchange = async {
                if command.expires <= now_ms() / 1000 || invite.expires <= now_ms() / 1000 {
                    return Err(invalid());
                }
                peer.chat(&request).await.map_err(|_| invalid())?;
                while let Some(event) = peer.next_event().await {
                    match event {
                        SessionEvent::Chat { text, .. } => {
                            let answer = ay::parse(&text, "p").map_err(|_| invalid())?;
                            if answer.mode == "reply" && answer.payload.starts_with("/autopair_answer\n") {
                                return Ok(Some(answer.payload));
                            }
                            break;
                        }
                        SessionEvent::Closed(_) => break,
                        _ => {}
                    }
                }
                Err(invalid())
            };
            let answer = tokio::time::timeout(Duration::from_secs(45), exchange).await;
            peer.close("Auto Pair complete");
            answer.unwrap_or_else(|_| Err(ConnectFfiError::Failed { message: "Auto Pair reply timed out".into() }))
        }
        .await;
        node.shutdown().await;
        result
    })
    .await?
}

/// Parse an `autoyou-connect://connect` link without connecting (for confirmation UI).
#[uniffi::export]
pub fn describe_link(link: String) -> Result<String, ConnectFfiError> {
    let ticket = autoyou_connect::ConnectTicket::decode(&link).map_err(|e| ConnectFfiError::Failed { message: e.to_string() })?;
    Ok(serde_json::json!({
        "host": ticket.endpoint_id().unwrap_or_default(),
        "name": ticket.name,
        "security": ticket.security,
        "autoyou_mode": ticket.security.autoyou_name(),
        "services": ticket.services,
        "expires_at_ms": ticket.expires_at_ms,
    })
    .to_string())
}

#[derive(uniffi::Object)]
pub struct ConnectNodeHandle {
    node: ConnectNode,
}

#[uniffi::export]
impl ConnectNodeHandle {
    pub fn endpoint_id(&self) -> String {
        self.node.endpoint_id()
    }

    /// A fresh `autoyou-connect://connect#t=...` link (show as text or QR code).
    pub fn link(&self, ttl_minutes: Option<u32>) -> Result<String, ConnectFfiError> {
        Ok(self.node.ticket(ttl_minutes.map(|m| Duration::from_secs(u64::from(m) * 60)))?)
    }

    /// `invite`, `link`, `password`, `password_totp` (or the AutoYou names
    /// `normal`, `secure`, `secure_professional`). Returns an `otpauth://`
    /// URI when a new authenticator secret was created.
    pub fn set_security(
        &self,
        mode: String,
        password: Option<String>,
        every_session: bool,
    ) -> Result<Option<String>, ConnectFfiError> {
        let mode: SecurityMode = mode.parse().map_err(|_| ConnectFfiError::Failed { message: "unknown security mode".into() })?;
        let secret = self.node.host().set_security(mode, password.as_deref(), true, KdfParams::default())?;
        self.node.host().set_password_every_session(every_session)?;
        Ok(secret.map(|s| s.otpauth_uri("AutoYou Connect", &self.node.host().snapshot().name)))
    }

    pub fn set_name(&self, name: String) -> Result<(), ConnectFfiError> {
        Ok(self.node.host().set_name(&name)?)
    }

    pub fn share(&self, name: String, target: String) -> Result<(), ConnectFfiError> {
        self.node.share(&name, &target)?;
        Ok(())
    }

    pub fn share_proxy(&self, name: String, allow_lan: bool) -> Result<(), ConnectFfiError> {
        self.node.share_proxy(&name, allow_lan)?;
        Ok(())
    }

    pub fn unshare(&self, name: String) -> Result<bool, ConnectFfiError> {
        Ok(self.node.unshare(&name)?)
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        self.node.host().peers().into_iter().map(|(id, p)| PeerInfo { id, name: p.name, scopes: p.grant.scopes }).collect()
    }

    pub fn revoke(&self, id: String) -> Result<bool, ConnectFfiError> {
        Ok(self.node.host().revoke(&id)?)
    }

    pub fn set_peer_scopes(&self, id: String, scopes: Vec<String>) -> Result<(), ConnectFfiError> {
        Ok(self.node.host().set_peer_scopes(&id, &scopes)?)
    }

    pub fn hosts(&self) -> Vec<HostInfo> {
        self.node.client().hosts().into_iter().map(|(id, h)| HostInfo { id, name: h.name, services: h.services }).collect()
    }

    pub fn forget_host(&self, id: String) -> Result<bool, ConnectFfiError> {
        Ok(self.node.client().forget(&id)?)
    }

    /// Join with an `autoyou-connect://connect` link or an AutoYou-Server pairing answer.
    pub async fn join(
        &self,
        link: String,
        password: Option<String>,
        totp: Option<String>,
    ) -> Result<Arc<ConnectSession>, ConnectFfiError> {
        let node = self.node.clone();
        let peer = run(async move { node.join_quic(&link, &credentials(password, totp)).await }).await??;
        Ok(ConnectSession::new(peer))
    }

    pub async fn reconnect(
        &self,
        host_id: String,
        password: Option<String>,
        totp: Option<String>,
    ) -> Result<Arc<ConnectSession>, ConnectFfiError> {
        let node = self.node.clone();
        let peer = run(async move { node.reconnect(&host_id, &credentials(password, totp)).await }).await??;
        Ok(ConnectSession::new(peer))
    }

    /// The next device that connected to this host.
    pub async fn next_session(&self) -> Option<Arc<ConnectSession>> {
        let node = self.node.clone();
        node.next_session().await.map(ConnectSession::new)
    }

    /// Move a joined session onto a WebRTC data channel (two in-band messages).
    pub async fn upgrade_to_webrtc(&self, session: Arc<ConnectSession>) -> Result<Arc<ConnectSession>, ConnectFfiError> {
        let node = self.node.clone();
        let peer = session.peer.clone();
        let upgraded = run(async move { node.upgrade_to_webrtc(&peer, &Credentials::none()).await }).await??;
        Ok(ConnectSession::new(upgraded))
    }

    pub async fn shutdown(&self) {
        let node = self.node.clone();
        let _ = run(async move { node.shutdown().await }).await;
    }
}

#[derive(uniffi::Object)]
pub struct ConnectSession {
    peer: PeerSession,
    forwards: Mutex<Vec<LocalForward>>,
}

impl ConnectSession {
    fn new(peer: PeerSession) -> Arc<Self> {
        Arc::new(Self { peer, forwards: Mutex::new(Vec::new()) })
    }
}

fn packet(frame: MediaFrame) -> MediaPacket {
    let h = frame.header;
    MediaPacket {
        kind: h.kind as u8,
        codec: h.codec as u8,
        keyframe: h.keyframe,
        source_id: h.source_id,
        sequence: h.sequence,
        timestamp_us: h.timestamp_us,
        duration_us: h.duration_us,
        width: h.width,
        height: h.height,
        channels: h.channels,
        data: frame.data,
    }
}

#[uniffi::export]
impl ConnectSession {
    pub fn info(&self) -> SessionInfo {
        SessionInfo {
            remote_id: self.peer.remote_id().to_string(),
            peer_name: self.peer.peer_name().map(str::to_string),
            transport: self.peer.transport().to_string(),
            role: if self.peer.role() == SessionRole::Host { "host".into() } else { "client".into() },
            services: Vec::new(),
            rtt_ms: self.peer.rtt_ms(),
        }
    }

    pub async fn send_chat(&self, text: String) -> Result<(), ConnectFfiError> {
        let peer = self.peer.clone();
        Ok(run(async move { peer.chat(&text).await }).await??)
    }

    /// A `voice_call_control` event as JSON, e.g.
    /// `{"event":"media_signal","call_id":"c1","signal":"offer","sdp":"..."}`.
    pub async fn send_call_event(&self, json: String) -> Result<(), ConnectFfiError> {
        let event: CallEvent = serde_json::from_str(&json).map_err(|e| ConnectFfiError::Failed { message: e.to_string() })?;
        if !event.is_valid() {
            return Err(ConnectError::Invalid("Invalid call control message".into()).into());
        }
        let peer = self.peer.clone();
        Ok(run(async move { peer.call(&event).await }).await??)
    }

    /// Any AutoYou envelope, e.g. `peer_control` with an application payload.
    pub async fn send_envelope(&self, message_type: String, payload_json: String) -> Result<(), ConnectFfiError> {
        let message_type: MessageType = serde_json::from_value(serde_json::Value::String(message_type))
            .map_err(|_| ConnectFfiError::Failed { message: "unknown message type".into() })?;
        let payload: serde_json::Value =
            serde_json::from_str(&payload_json).map_err(|e| ConnectFfiError::Failed { message: e.to_string() })?;
        let peer = self.peer.clone();
        Ok(run(async move { peer.send_envelope(&Envelope::new(message_type, payload)).await }).await??)
    }

    /// One encoded media unit; dropped rather than delivered after `max_age_ms`.
    pub async fn send_media(&self, packet: MediaPacket, max_age_ms: u32) -> Result<(), ConnectFfiError> {
        let invalid = || ConnectFfiError::Failed { message: "invalid media kind or codec".into() };
        let header = MediaHeader {
            kind: MediaKind::from_u8(packet.kind).ok_or_else(invalid)?,
            codec: Codec::from_u8(packet.codec).ok_or_else(invalid)?,
            keyframe: packet.keyframe,
            generation: 1,
            authorization_epoch: 0,
            source_id: packet.source_id,
            sequence: packet.sequence,
            timestamp_us: packet.timestamp_us,
            duration_us: packet.duration_us,
            length: packet.data.len(),
            width: packet.width,
            height: packet.height,
            channels: packet.channels,
        };
        let peer = self.peer.clone();
        let frame = MediaFrame { header, data: packet.data };
        Ok(run(async move { peer.send_media(frame, Duration::from_millis(u64::from(max_age_ms))).await }).await??)
    }

    /// The next event; `None` once the session is closed.
    pub async fn next_event(&self) -> Option<ConnectEvent> {
        let peer = self.peer.clone();
        let event = peer.next_event().await?;
        let blank = ConnectEvent { kind: String::new(), text: None, json: None, media: None, rtt_ms: None };
        Some(match event {
            SessionEvent::Chat { text, .. } => ConnectEvent { kind: "chat".into(), text: Some(text), ..blank },
            SessionEvent::Call(call) => ConnectEvent { kind: "call".into(), json: serde_json::to_string(&call).ok(), ..blank },
            SessionEvent::Message(envelope) => {
                ConnectEvent { kind: "message".into(), json: serde_json::to_string(&envelope).ok(), ..blank }
            }
            SessionEvent::Media(frame) => ConnectEvent { kind: "media".into(), media: Some(packet(frame)), ..blank },
            SessionEvent::Input(bytes) => ConnectEvent { kind: "input".into(), text: String::from_utf8(bytes).ok(), ..blank },
            SessionEvent::Rtt(ms) => ConnectEvent { kind: "rtt".into(), rtt_ms: Some(ms), ..blank },
            SessionEvent::Closed(reason) => ConnectEvent { kind: "closed".into(), text: Some(reason), ..blank },
        })
    }

    /// Expose a remote shared app on a local port; returns the URL to load in
    /// a WebView or browser (`listen` like `127.0.0.1:0`).
    pub async fn forward(&self, service: String, listen: String) -> Result<String, ConnectFfiError> {
        let address: std::net::SocketAddr =
            listen.parse().map_err(|_| ConnectFfiError::Failed { message: format!("invalid listen address {listen}") })?;
        if !address.ip().is_loopback() {
            return Err(ConnectFfiError::Failed { message: "forward listen address must be loopback".into() });
        }
        let session = self.peer.session().clone();
        let forward = run(async move { autoyou_connect::http::forward(session, &service, address).await })
            .await?
            .map_err(|e| ConnectFfiError::Failed { message: e.to_string() })?;
        let url = forward.url();
        self.forwards.lock().unwrap_or_else(|p| p.into_inner()).push(forward);
        Ok(url)
    }

    pub fn close(&self) {
        self.forwards.lock().unwrap_or_else(|p| p.into_inner()).clear();
        self.peer.close("closed by the application");
    }
}

#[tokio::test]
async fn cancelled_mobile_wait_preserves_next_event_and_shutdown_ends_reads() {
    use std::time::Duration;
    let dir = std::env::temp_dir().join(format!("connect-ffi-{}-{}", std::process::id(), autoyou_connect::wire::now_ms()));
    let app = start_app(dir.to_string_lossy().into_owned(), "loopback".into()).await.unwrap();
    assert!(tokio::time::timeout(Duration::from_millis(20), app.next_event()).await.is_err());
    let _ = app.engine.events.send(serde_json::json!({"type":"synthetic"}));
    assert!(app.next_event().await.unwrap().contains("synthetic"));
    app.shutdown().await;
    assert!(tokio::time::timeout(Duration::from_secs(2), app.next_event()).await.unwrap().is_none());
    let _ = std::fs::remove_dir_all(dir);
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoyou_connect::wire::ay;

    #[test]
    fn mobile_role_change_can_be_polled_outside_tokio() {
        use std::future::Future;
        use std::task::{Context, Poll, Waker};

        let dir = tempfile::tempdir().unwrap();
        let app = runtime().block_on(start_app(dir.path().to_string_lossy().into_owned(), "loopback".into())).unwrap();
        for role in ["client", "both"] {
            assert!(tokio::runtime::Handle::try_current().is_err());
            let mut change = Box::pin(app.set_role(role.into()));
            match change.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
                Poll::Ready(result) => result.unwrap(),
                Poll::Pending => runtime().block_on(change).unwrap(),
            }
        }
        runtime().block_on(app.shutdown());
    }

    #[tokio::test]
    async fn one_time_signaling_prefers_direct_and_supports_iroh_only() {
        let dir = tempfile::tempdir().unwrap();
        let mut options = NodeOptions::named("AutoYou Pairing");
        options.network.mode = NetworkMode::Loopback;
        options.state_dir = Some(dir.path().join("host"));
        let host = ConnectNode::start(options).await.unwrap();
        host.host().set_security(SecurityMode::Invite, None, true, KdfParams::default()).unwrap();
        for direct in [true, false] {
            let mut ticket = host.ticket_struct(Some(Duration::from_secs(120))).unwrap();
            if !direct {
                ticket.quic = None;
            }
            let link = ticket.link().unwrap();
            let request = ay::issue("p", "request", "/autopair\nsynthetic-offer", None, [None; 4], None).unwrap();
            let answer = "/autopair_answer\nsynthetic-answer";
            let cache = dir.path().to_string_lossy().into_owned();
            let receive = async {
                let session = host.next_session().await.unwrap();
                assert_eq!(session.transport() == "noq", direct);
                while let Some(event) = session.next_event().await {
                    if let SessionEvent::Chat { text, .. } = event {
                        assert_eq!(text, request);
                        session.chat(&ay::issue("p", "reply", answer, None, [None; 4], None).unwrap()).await.unwrap();
                        return session;
                    }
                }
                panic!("No request received")
            };
            let exchange = exchange_auto_pair(link, request.clone(), cache);
            let (_, result) =
                tokio::time::timeout(Duration::from_secs(25), async { tokio::join!(receive, exchange) }).await.unwrap();
            assert_eq!(result.unwrap().as_deref(), Some(answer));
        }
        host.shutdown().await;
    }
}
