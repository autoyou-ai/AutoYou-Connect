// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The app engine: one node that hosts, joins, or does both at the same time;
//! live peer & AutoYou-Server sessions; conversations; spaces; bidirectional
//! file and media transfers; HTTP-via-SCTP web proxying; pending calls; and
//! automatic reconnection.

mod agents;
mod preview;
mod recovery;
use crate::files::{
    OutgoingSpec, TransferItem, TransferStore, infer_mime_and_kind, is_file_stream, new_transfer_id, receive_stream,
    sanitize_filename, send_stream, sha256_file,
};
use crate::pairing_manager::PairingManager;
use crate::pap::{InvokeEvalOutcome, PapManager, PendingPapApproval, PermittedRun};
use crate::server_client::{
    AsyncHttpRequestHandler, PendingServerSession, SavedServer, ServerCallbacks, ServerSession, inspect_server_input,
    parse_ice_servers, resolve_server_credentials,
};
use crate::settings::{UiSettings, normalize_role};
use autoyou_connect::{
    ConnectError, ConnectNode, ConnectTicket, Credentials, NodeError, PeerSession, SessionEvent,
    core::SessionRole,
    http::{LocalForward, ServiceKind, ServiceSpec},
    wire::{MessageType, ProtocolError, call::CallEvent, envelope::Envelope, now_ms},
};
use autoyou_connect_pairing::autopair::{AutoPairClientResult, IncomingPairedSession};
use bytes::Bytes;
use http_body_util::Full;
use hyper_util::rt::TokioIo;
pub(crate) use preview::Preview;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc};

/// The conversation of the space this device hosts.
pub const MY_SPACE: &str = "space";
const HISTORY: usize = 300;
/// How long a server gets to run a shared agent. It may first wait for its own owner's approval.
const PAP_SERVER_RUN_LIMIT: Duration = Duration::from_secs(540);
/// Longer than the server's limit, so the host's own answer arrives first.
const PAP_PEER_RUN_LIMIT: Duration = Duration::from_secs(560);

/// Shown when something needs this device to accept connections, but its role is Join.
pub(crate) const NEEDS_HOST_ROLE: &str = "This device is set to Join only. Change its role to Both or Host in Settings first.";
/// Shown when something needs this device to join others, but its role is Host.
pub(crate) const NEEDS_JOIN_ROLE: &str = "This device is set to Host only. Change its role to Both or Join in Settings first.";
pub(crate) const NOT_CONNECTED: &str = "Not connected right now. Reconnect, then try again.";
pub(crate) const CANNOT_SAVE: &str = "Couldn't save this on your device. Check that it has free space, then try again.";
pub(crate) const NO_SECURE_KEY: &str = "This device couldn't create a secure key. Restart AutoYou Connect, then try again.";

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// An error with a stable code for the UI and a plain-language message.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ApiError {
    pub code: &'static str,
    pub message: String,
}

impl ApiError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new("invalid", message)
    }
    /// A plain message for the person, with the technical cause kept in the log.
    /// Never pass a password, code, token or invite as the cause.
    pub(crate) fn logged(code: &'static str, message: impl Into<String>, cause: impl std::fmt::Display) -> Self {
        tracing::warn!(code, %cause, "request failed");
        Self::new(code, message)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<NodeError> for ApiError {
    fn from(error: NodeError) -> Self {
        match error {
            NodeError::Connect(error) => error.into(),
            NodeError::Http(error) => error.into(),
            NodeError::Transport(cause) => Self::logged(
                "network",
                "AutoYou Connect couldn't start its network connection. Check your network, then restart the app.",
                cause,
            ),
            NodeError::Invalid(detail) => invalid_input(&detail),
        }
    }
}

/// The connection crates name input problems for developers. Say them in plain words here.
fn invalid_input(detail: &str) -> ApiError {
    let message = match detail {
        "name" => "Use a name of 1 to 128 characters.",
        "unknown scope" => "That permission isn't available. Choose one from the list.",
        "unknown peer" => "That device isn't on your list. If you removed it, invite it again.",
        "no link secret" => "There is no invite link yet. In Sharing, choose who can join, then make a new invite.",
        "security parameters" => {
            "Those security settings didn't work. Set the password again in Sharing, or ask for a new invite if you are joining."
        }
        "password task" => "The password couldn't be checked. Try again.",
        "random number generator" => NO_SECURE_KEY,
        _ => {
            tracing::warn!(%detail, "request not accepted");
            "That didn't work. Check what you entered, then try again."
        }
    };
    ApiError::invalid(message)
}

impl From<ConnectError> for ApiError {
    fn from(error: ConnectError) -> Self {
        tracing::debug!(%error, "connection error");
        match error {
            ConnectError::PasswordRequired => {
                Self::new("password_required", "The other device asks for its password. Enter it to connect.")
            }
            ConnectError::TotpRequired => Self::new(
                "code_required",
                "The other device also asks for a 6-digit code. Enter the current one from its authenticator app.",
            ),
            ConnectError::NeedsPairing => {
                Self::new("needs_invite", "This device is no longer paired with the other one. Ask for a new invite link.")
            }
            ConnectError::RateLimited(ms) => {
                Self::new("rate_limited", format!("Too many attempts. Try again in {} seconds.", ms.div_ceil(1000)))
            }
            ConnectError::ServerProofMismatch => Self::new(
                "denied",
                "The other device couldn't prove that it knows the password, so this was stopped. Ask for a new invite.",
            ),
            ConnectError::Denied(reason) if reason.contains("expired") => {
                Self::new("expired", "This invite link has expired. Ask for a new one.")
            }
            ConnectError::Denied(reason) if reason.contains("too many open invitations") => {
                Self::new("denied", "Too many invite links are open. Wait for some to expire, then make a new one.")
            }
            ConnectError::Denied(_) => {
                Self::new("denied", "The other device didn't accept this link or password. Check them, or ask for a new invite.")
            }
            ConnectError::Link(_) | ConnectError::Timeout => {
                Self::new("unreachable", "Couldn't reach the other device. Check that it's turned on and online, then try again.")
            }
            ConnectError::Protocol(ProtocolError::Expired) => {
                Self::new("expired", "This invite link has expired. Ask for a new one.")
            }
            ConnectError::Protocol(_) => Self::invalid("That doesn't look like an AutoYou link. Copy all of it and try again."),
            ConnectError::Invalid(detail) => invalid_input(&detail),
            ConnectError::Storage(cause) => Self::logged("storage", CANNOT_SAVE, cause),
        }
    }
}

// Agent lists travel on independent streams. A slow initial bind or its
// acknowledgement must not overwrite a newer grant or withdrawal. Keep
// both counters on the connection so a reconnect always starts fresh.
#[derive(Default)]
struct OfferOrder {
    sent: u64,
    received: u64,
}

impl OfferOrder {
    fn accept(&mut self, revision: Option<&Value>) -> bool {
        let Some(value) = revision else {
            // Peers predating revisions always omit this field.
            return self.received == 0;
        };
        let Some(next) = value.as_u64().filter(|n| *n > self.received) else { return false };
        self.received = next;
        true
    }
}

struct Live {
    offers: OfferOrder,
    peer: PeerSession,
    role: SessionRole,
    remote: String,
    forwards: Vec<LocalForward>,
}

struct LiveServer {
    session_num: u64,
    server: Arc<ServerSession>,
    proxy_url: Option<String>,
    proxy_token: Option<String>,
}

struct LiveHostSctp {
    session_num: u64,
    sender_label: String,
    pairing_mode: String,
    session: Arc<ServerSession>,
}

#[derive(Clone)]
struct HostStatus {
    status: &'static str,
    attempt: u32,
    next_at: Instant,
    error: Option<String>,
}

/// Facts about the shell the engine runs in.
#[derive(Debug, Clone, Default)]
pub struct Platform {
    /// `desktop`, `cli`, `mobile` or `browser`.
    pub shell: &'static str,
    /// Calls open in the user's browser (Linux desktop).
    pub calls_in_browser: bool,
    pub os: &'static str,
}

pub struct Engine {
    pub node: ConnectNode,
    pub state_dir: PathBuf,
    pub platform: Platform,
    pub events: broadcast::Sender<Value>,
    pub desktop: std::sync::OnceLock<Arc<dyn crate::desktop::DesktopReceiver>>,
    pub transfers: Arc<TransferStore>,
    pub pairing: Arc<PairingManager>,
    pub(crate) authenticator: Mutex<crate::authenticator::Setup>,
    pub pap: Arc<PapManager>,
    pub(crate) library: crate::library::Library,
    incoming_paired_rx: Mutex<Option<mpsc::Receiver<IncomingPairedSession>>>,
    /// PAP requests waiting for an answer, each with the only peer or server that may give it.
    pap_waiters: Mutex<HashMap<String, preview::Pending>>,
    settings: Mutex<UiSettings>,
    sessions: Mutex<BTreeMap<u64, Live>>,
    servers: Mutex<BTreeMap<String, SavedServer>>,
    live_servers: Mutex<BTreeMap<String, LiveServer>>,
    live_host_sctp: Mutex<BTreeMap<String, LiveHostSctp>>,
    next_id: AtomicU64,
    conversations: Mutex<HashMap<String, VecDeque<Value>>>,
    pending_calls: Mutex<crate::call_cache::Cache>,
    presence: Mutex<HashMap<String, Vec<Value>>>,
    statuses: Mutex<HashMap<String, HostStatus>>,
    joining: Mutex<recovery::Pending>,
    message_id: AtomicU64,
    /// Listening ports the engine owns (excluded from app detection).
    pub own_ports: Mutex<Vec<u16>>,
    /// The loopback dashboard address, when one runs.
    pub dashboard_url: Mutex<Option<String>>,
}

/// Shown when someone starts a live call to an AutoYou server from Connect.
pub(crate) const SERVER_CALLS_UNAVAILABLE: &str =
    "Calls to an AutoYou server are not available in Connect yet. Send a voice message instead.";

impl Engine {
    pub fn new(node: ConnectNode, state_dir: PathBuf, settings: UiSettings, platform: Platform) -> Arc<Self> {
        Self::new_with_network(node, state_dir, settings, platform, false)
    }

    pub fn new_with_network(
        node: ConnectNode,
        state_dir: PathBuf,
        settings: UiSettings,
        platform: Platform,
        loopback_only: bool,
    ) -> Arc<Self> {
        let transfers = Arc::new(TransferStore::open(&state_dir));
        let servers = load_servers(&state_dir.join("servers.json"));
        let host_snap = node.host().snapshot();
        let endpoint_id = node.endpoint_id();
        let ice_val = Value::Array(settings.ice_servers.iter().map(|u| json!(u)).collect());
        let (pairing, incoming_rx) = PairingManager::new(
            state_dir.clone(),
            host_snap.name.clone(),
            endpoint_id.clone(),
            endpoint_id.clone(),
            parse_ice_servers(Some(&ice_val)),
            loopback_only,
        );
        pairing.bind_authenticator(node.clone());
        let pap = Arc::new(PapManager::open(state_dir.clone(), endpoint_id, host_snap.name));
        let library = crate::library::Library::open(&state_dir);
        node.set_accept_enabled(settings.accepts_incoming());
        Arc::new(Self {
            node,
            state_dir,
            platform,
            events: broadcast::channel(2048).0,
            desktop: std::sync::OnceLock::new(),
            transfers,
            pairing,
            authenticator: Mutex::default(),
            pap,
            library,
            incoming_paired_rx: Mutex::new(Some(incoming_rx)),
            pap_waiters: Mutex::new(HashMap::new()),
            settings: Mutex::new(settings),
            sessions: Mutex::new(BTreeMap::new()),
            servers: Mutex::new(servers),
            live_servers: Mutex::new(BTreeMap::new()),
            live_host_sctp: Mutex::new(BTreeMap::new()),
            next_id: AtomicU64::new(1),
            conversations: Mutex::new(HashMap::new()),
            pending_calls: Mutex::new(crate::call_cache::Cache::default()),
            presence: Mutex::new(HashMap::new()),
            statuses: Mutex::new(HashMap::new()),
            joining: Mutex::new(HashMap::new()),
            message_id: AtomicU64::new(1),
            own_ports: Mutex::new(Vec::new()),
            dashboard_url: Mutex::new(None),
        })
    }

    /// Accept peers, incoming DTLS 1.3 paired visitors, auto-start enabled host pairing
    /// modes (Telegram Link, Local Pair, Cloud Pair, Bluetooth Pair), and keep joined hosts connected.
    pub fn start(self: &Arc<Self>) {
        let engine = self.clone();
        tokio::spawn(async move {
            while let Some(peer) = engine.node.next_session().await {
                if !engine.settings().accepts_incoming() {
                    peer.close("this device is in client-only mode");
                    continue;
                }
                engine.add(peer);
            }
        });
        if let Some(mut paired_rx) = lock(&self.incoming_paired_rx).take() {
            let engine = self.clone();
            tokio::spawn(async move {
                while let Some(incoming) =
                    tokio::select! {biased; ()=engine.node.stopped()=>None, incoming=paired_rx.recv()=>incoming}
                {
                    if !engine.settings().accepts_incoming() && incoming.pairing_mode != "peer_link" {
                        incoming.peer.close();
                        continue;
                    }
                    let eng = engine.clone();
                    tokio::spawn(async move {
                        let _ = eng.admit_incoming_sctp(incoming).await;
                    });
                }
            });
        }
        if self.settings().accepts_incoming() {
            let pairing = self.pairing.clone();
            tokio::spawn(async move {
                pairing.start_enabled_host_services().await;
            });
        }
        let engine = Arc::downgrade(self);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let Some(engine) = engine.upgrade() else { return };
                if engine.node.is_stopped() {
                    return;
                }
                engine.reconnect_due();
            }
        });
    }

    pub fn settings(&self) -> UiSettings {
        lock(&self.settings).clone()
    }

    pub fn update_settings(&self, change: impl FnOnce(&mut UiSettings)) -> Result<UiSettings, ApiError> {
        let mut settings = lock(&self.settings);
        let mut next = settings.clone();
        change(&mut next);
        next.save(&self.state_dir).map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
        *settings = next.clone();
        Ok(next)
    }

    /// Dynamically switch operating role (`both`, `host`, or `client`) without restarting.
    pub fn set_role(&self, role: &str) -> Result<Value, ApiError> {
        let normalized = normalize_role(role).ok_or_else(|| ApiError::invalid("Choose Both, Host or Join."))?;
        let updated = self.update_settings(|s| {
            s.role = normalized.to_string();
        })?;
        self.node.set_accept_enabled(updated.accepts_incoming());
        if !updated.accepts_incoming() {
            self.node.host().cancel_invitations();
            for live in lock(&self.live_servers).values().filter(|l| l.server.pairing_mode == "peer_link") {
                live.server
                    .set_permissions(live.server.permissions().into_iter().filter(|s| s != "browser" && s != "proxy").collect());
            }
            self.notify_peer_shared_apps();
            let visitor_ids: Vec<u64> =
                lock(&self.sessions).iter().filter(|(_, live)| live.role == SessionRole::Host).map(|(id, _)| *id).collect();
            for id in visitor_ids {
                if let Some(live) = lock(&self.sessions).remove(&id) {
                    live.peer.close("host switched to client-only mode");
                }
            }
            for (_, host_sctp) in std::mem::take(&mut *lock(&self.live_host_sctp)) {
                host_sctp.session.close("host switched to client-only mode");
            }
            let pairing = self.pairing.clone();
            tokio::spawn(async move {
                pairing.stop_all_host_services().await;
            });
            self.broadcast_presence();
        } else {
            let pairing = self.pairing.clone();
            tokio::spawn(async move {
                pairing.start_enabled_host_services().await;
            });
        }
        if !updated.joins_outgoing() {
            for (_, stop) in lock(&self.joining).drain() {
                stop.notify_one();
            }
            let client_ids: Vec<u64> =
                lock(&self.sessions).iter().filter(|(_, live)| live.role == SessionRole::Client).map(|(id, _)| *id).collect();
            for id in client_ids {
                if let Some(live) = lock(&self.sessions).remove(&id) {
                    live.peer.close("switched to server-only mode");
                }
            }
            for (_, srv) in std::mem::take(&mut *lock(&self.live_servers)) {
                srv.server.close("switched to server-only mode");
            }
        }
        self.emit(json!({"type": "state"}));
        Ok(json!({"role": updated.role}))
    }

    pub fn my_name(&self) -> String {
        self.node.host().snapshot().name
    }

    /// Tell every host this device joined its current name (after a rename),
    /// and refresh the member list of the space it hosts.
    pub fn announce_name(&self) {
        let hello = Envelope::new(MessageType::PeerControl, json!({"event": "hello", "name": self.my_name()}));
        for live in lock(&self.sessions).values() {
            if live.role == SessionRole::Client {
                let (peer, hello) = (live.peer.clone(), hello.clone());
                tokio::spawn(async move {
                    let _ = peer.send_envelope(&hello).await;
                });
            }
        }
        self.broadcast_presence();
    }

    pub fn emit(&self, event: Value) {
        let _ = self.events.send(event);
    }

    /// A device set to Join only hosts no space, even when the switch is still on.
    fn space_enabled(&self) -> bool {
        self.node.host().snapshot().space && self.settings().accepts_incoming()
    }

    fn peer_name(&self, id: &str) -> Option<String> {
        self.node.host().peers().into_iter().find(|(peer, _)| peer == id).and_then(|(_, record)| record.name)
    }

    pub(crate) fn rename_member(&self, id: &str, name: &str) -> Result<(), ApiError> {
        let name = name.trim();
        if name.is_empty()
            || name.chars().count() > 64
            || name.chars().any(char::is_control)
            || self.my_name().eq_ignore_ascii_case(name)
            || self
                .node
                .host()
                .peers()
                .iter()
                .any(|(other, peer)| other != id && peer.name.as_ref().is_some_and(|n| n.eq_ignore_ascii_case(name)))
            || lock(&self.live_host_sctp).iter().any(|(other, peer)| other != id && peer.sender_label.eq_ignore_ascii_case(name))
        {
            return Err(ApiError::invalid("Choose a unique display name up to 64 characters."));
        }
        if id.starts_with("sctp:") {
            let mut visitors = lock(&self.live_host_sctp);
            let peer = visitors.get_mut(id).ok_or_else(|| ApiError::invalid("This connection ended."))?;
            peer.sender_label = name.to_string();
        } else {
            self.node.host().rename_peer(id, name)?;
        }
        self.broadcast_presence();
        self.emit(json!({"type":"state"}));
        Ok(())
    }

    fn member_name(&self, id: &str) -> String {
        self.peer_name(id).unwrap_or_else(|| "Guest".to_string())
    }

    fn host_name(&self, id: &str) -> Option<String> {
        if let Some(srv) = lock(&self.servers).get(id) {
            return Some(srv.name.clone());
        }
        self.node.client().hosts().into_iter().find(|(host, _)| host == id).and_then(|(_, h)| h.name)
    }

    fn conversation_of(&self, role: SessionRole, remote: &str) -> String {
        if role == SessionRole::Client {
            remote.to_string()
        } else if self.space_enabled() {
            MY_SPACE.to_string()
        } else {
            remote.to_string()
        }
    }

    // Server snapshots have fresh envelope ids. Only the final message belongs
    // in history, in unread counts, or in a space relay.
    fn server_chat(&self, conversation: &str, sender: &str, text: &str, payload: &Value) {
        let meta = &payload["metadata"];
        if meta["is_progress"] == true || text.trim().is_empty() {
            return;
        }
        let request = meta["original_message_id"].as_str().unwrap_or_default();
        if meta["is_streaming"] == true {
            if !request.is_empty() {
                self.emit(json!({"type": "chat-preview", "conversation": conversation, "request": request, "text": text}));
            }
            return;
        }
        let mut msg = self.message(conversation, sender, meta["is_transcription"] == true, text);
        agents::label_assistant(&mut msg, Some(meta));
        if meta["source"] != "media_reply" && !request.is_empty() {
            msg["request"] = json!(request);
        }
        self.record(conversation, msg);
    }

    fn record(&self, conversation: &str, message: Value) {
        let mut conversations = lock(&self.conversations);
        let history = conversations.entry(conversation.to_string()).or_default();
        // Deduplicate attachment messages if an update re-records the same transfer_id.
        if let Some(tid) = message.get("attachment").and_then(|a| a.get("id")).and_then(Value::as_str)
            && let Some(existing) =
                history.iter_mut().find(|m| m.get("attachment").and_then(|a| a.get("id")).and_then(Value::as_str) == Some(tid))
        {
            *existing = message.clone();
            drop(conversations);
            self.emit(json!({"type": "chat", "conversation": conversation, "message": message}));
            return;
        }
        if history.len() >= HISTORY {
            history.pop_front();
        }
        history.push_back(message.clone());
        drop(conversations);
        self.emit(json!({"type": "chat", "conversation": conversation, "message": message}));
    }

    fn message(&self, from_id: &str, from_name: &str, mine: bool, text: &str) -> Value {
        json!({
            "id": self.message_id.fetch_add(1, Ordering::Relaxed),
            "from_id": from_id,
            "from_name": from_name,
            "mine": mine,
            "text": text,
            "at_ms": now_ms(),
        })
    }

    fn attachment_message(&self, item: &TransferItem) -> Value {
        json!({
            "id": self.message_id.fetch_add(1, Ordering::Relaxed),
            "from_id": item.from_id,
            "from_name": item.from_name,
            "mine": item.mine,
            "text": item.caption,
            "attachment": item.to_public_json(),
            "at_ms": item.at_ms,
        })
    }

    pub fn messages(&self, conversation: &str) -> Value {
        let transfers = &self.transfers;
        let list: Vec<Value> = lock(&self.conversations)
            .get(conversation)
            .map(|h| {
                h.iter()
                    .map(|m| {
                        let mut cloned = m.clone();
                        if let Some(tid) = m.get("attachment").and_then(|a| a.get("id")).and_then(Value::as_str)
                            && let Some(fresh) = transfers.get(tid)
                        {
                            cloned["attachment"] = fresh.to_public_json();
                        }
                        cloned
                    })
                    .collect()
            })
            .unwrap_or_default();
        json!(list)
    }

    pub fn transfers_list(&self, conversation: Option<&str>) -> Value {
        json!(self.transfers.list(conversation))
    }

    pub fn cancel_transfer(&self, id: &str) -> bool {
        let ok = self.transfers.cancel(id);
        if let Some(item) = self.transfers.get(id) {
            self.emit(json!({"type": "transfer", "transfer": item.to_public_json()}));
        }
        ok
    }

    /// Register a live session and start consuming its events and application streams.
    pub fn add(self: &Arc<Self>, peer: PeerSession) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let role = peer.role();
        let remote = peer.remote_id().to_string();
        if role == SessionRole::Host && self.peer_name(&remote).is_none() {
            let _ = self.node.host().rename_peer(&remote, &format!("Guest {}", &new_transfer_id()[..6]));
        }
        lock(&self.sessions).insert(
            id,
            Live { peer: peer.clone(), role, remote: remote.clone(), forwards: Vec::new(), offers: OfferOrder::default() },
        );
        if role == SessionRole::Client {
            lock(&self.statuses).remove(&remote);
            let hello = Envelope::new(MessageType::PeerControl, json!({"event": "hello", "name": self.my_name()}));
            let greeting = peer.clone();
            tokio::spawn(async move {
                let _ = greeting.send_envelope(&hello).await;
            });
        }
        if self.pap.is_enabled() {
            self.send_agent_offers(id, "pap_offline_bind");
        }
        self.emit(json!({"type": "session", "session": id, "role": role_name(role), "remote": remote}));
        if role == SessionRole::Host {
            self.broadcast_presence();
        }
        let engine_events = self.clone();
        let peer_events = peer.clone();
        let remote_events = remote.clone();
        tokio::spawn(async move { engine_events.pump(id, peer_events, role, remote_events).await });

        let engine_streams = self.clone();
        tokio::spawn(async move { engine_streams.pump_streams(peer, role, remote).await });
        id
    }

    async fn pump_streams(self: Arc<Self>, peer: PeerSession, role: SessionRole, remote: String) {
        while let Some(incoming) = peer.accept_app_stream().await {
            if is_file_stream(&incoming) {
                if role == SessionRole::Host && !peer.session().permits("files") {
                    incoming.reject("Files are disabled").await;
                    continue;
                }
                let admitted = peer.session().clone();
                let engine = self.clone();
                let remote_clone = remote.clone();
                tokio::spawn(async move {
                    let meta = incoming.metadata().clone();
                    let (sender_id, sender_name, conversation) = if role == SessionRole::Client {
                        let fid = meta.get("from_id").and_then(Value::as_str).unwrap_or(&remote_clone).to_string();
                        let fname = meta
                            .get("from_name")
                            .and_then(Value::as_str)
                            .map(str::to_string)
                            .or_else(|| engine.host_name(&remote_clone))
                            .unwrap_or_else(|| "Other device".into());
                        (fid, fname, remote_clone.clone())
                    } else {
                        let fname = engine.member_name(&remote_clone);
                        let conv = engine.conversation_of(role, &remote_clone);
                        (remote_clone.clone(), fname, conv)
                    };
                    let emit_engine = engine.clone();
                    let result = receive_stream(
                        engine.transfers.clone(),
                        incoming,
                        conversation.clone(),
                        sender_id.clone(),
                        sender_name.clone(),
                        move |ev| emit_engine.emit(ev),
                    )
                    .await;
                    if let Ok(item) = result
                        && (role != SessionRole::Host || admitted.permits("files"))
                    {
                        let msg = engine.attachment_message(&item);
                        engine.record(&conversation, msg);
                        // In a hosted space, relay the verified file to all other online members!
                        if role == SessionRole::Host
                            && conversation == MY_SPACE
                            && let Some(saved_path) = item.local_path.clone()
                        {
                            engine.relay_space_file(Some(&remote_clone), &item, saved_path);
                        }
                    }
                });
            } else {
                incoming.reject("unsupported application stream").await;
            }
        }
    }

    fn relay_space_file(self: &Arc<Self>, except: Option<&str>, item: &TransferItem, path: PathBuf) {
        let targets: Vec<PeerSession> = lock(&self.sessions)
            .values()
            .filter(|live| {
                live.role == SessionRole::Host && live.peer.session().permits("files") && except != Some(live.remote.as_str())
            })
            .map(|live| live.peer.clone())
            .collect();
        for peer in targets {
            let relay_id = new_transfer_id();
            let spec = OutgoingSpec {
                id: relay_id.clone(),
                conversation: MY_SPACE.into(),
                source_path: path.clone(),
                filename: item.filename.clone(),
                mime: item.mime.clone(),
                media_kind: item.media_kind.clone(),
                size: item.size,
                sha256: item.sha256.clone(),
                from_id: String::new(),
                from_name: item.from_name.clone(),
                caption: item.caption.clone(),
                space: true,
                duration_ms: item.duration_ms,
            };
            let store = self.transfers.clone();
            let events = self.events.clone();
            let cancel_rx = store.register_cancel(&relay_id);
            let session = peer.session().clone();
            tokio::spawn(async move {
                if send_stream(store.clone(), session, spec, cancel_rx, |_| {}).await.is_err() {
                    let _ = events.send(json!({"type":"relay-failed","count":1}));
                }
                store.finish_cancel(&relay_id);
            });
        }
    }

    async fn pump(self: Arc<Self>, id: u64, peer: PeerSession, role: SessionRole, remote: String) {
        while let Some(event) = peer.next_event().await {
            match event {
                SessionEvent::Chat { text, envelope } => {
                    if role == SessionRole::Host && !peer.session().permits("chat") {
                        continue;
                    }
                    self.on_chat(role, &remote, &text, &envelope);
                    if envelope.payload.get("space") != Some(&Value::Bool(true))
                        && envelope.str_field("from_id").is_none_or(|s| s == remote)
                    {
                        self.maybe_answer(id, &remote, &text, &Value::Object(envelope.payload.clone()));
                    }
                }
                SessionEvent::Message(envelope) if envelope.message_type() == MessageType::PeerControl => {
                    self.on_peer_control(id, role, &remote, &envelope);
                }
                SessionEvent::Message(envelope)
                    if envelope.message_type() == MessageType::VoiceCallControl
                        && envelope
                            .str_field("event")
                            .is_some_and(|name| name.starts_with("remote_desktop_") || name == "connect_desktop") =>
                {
                    if let Some(receiver) = self.desktop.get() {
                        receiver.message(id, &peer, &envelope);
                    }
                }
                SessionEvent::Message(envelope) => {
                    self.emit(json!({"type": "message", "session": id, "message_type": envelope.message_type(), "payload": envelope.payload}));
                }
                SessionEvent::Call(call) => self.on_call(id, role, &remote, call),
                SessionEvent::Rtt(ms) => self.emit(json!({"type": "rtt", "session": id, "remote": remote, "rtt_ms": ms})),
                SessionEvent::Media(frame) => {
                    if matches!(
                        frame.header.kind,
                        autoyou_connect::wire::media::MediaKind::Screen | autoyou_connect::wire::media::MediaKind::SystemAudio
                    ) && let Some(receiver) = self.desktop.get()
                    {
                        receiver.media(id, frame);
                        continue;
                    }
                    self.emit(json!({
                        "type": "media",
                        "session": id,
                        "remote": remote,
                        "kind": frame.header.kind as u8,
                        "codec": frame.header.codec as u8,
                        "keyframe": frame.header.keyframe,
                        "sequence": frame.header.sequence,
                        "bytes": frame.data.len(),
                    }));
                }
                SessionEvent::Input(_) => {}
                SessionEvent::Closed(reason) => {
                    self.library.disconnect(id);
                    if let Some(receiver) = self.desktop.get() {
                        receiver.closed(id);
                    }
                    let removed = lock(&self.sessions).remove(&id).is_some();
                    lock(&self.pending_calls).remove(&id);
                    if self.session_for(&remote).is_none() {
                        self.pap_connection_closed(&remote);
                    }
                    if role == SessionRole::Client {
                        // A late close must not undo a pause, forget or replacement.
                        let _pending = lock(&self.joining);
                        if removed && !self.joined(&remote) && !self.settings().paused_hosts.contains(&remote) {
                            lock(&self.presence).remove(&remote);
                            let revoked = reason.contains("revoked");
                            lock(&self.statuses).insert(
                                remote.clone(),
                                HostStatus {
                                    status: if revoked { "needs_invite" } else { "offline" },
                                    attempt: 0,
                                    next_at: Instant::now() + Duration::from_secs(2),
                                    error: revoked
                                        .then(|| "The other device removed this one. Ask for a new invite.".to_string()),
                                },
                            );
                        }
                    } else {
                        self.broadcast_presence();
                    }
                    self.emit(json!({"type": "closed", "session": id, "remote": remote, "reason": reason}));
                    return;
                }
            }
        }
    }

    fn on_chat(&self, role: SessionRole, remote: &str, text: &str, envelope: &Envelope) {
        let text: String = text.chars().take(8000).collect();
        if role == SessionRole::Client {
            let from_id = envelope.str_field("from_id").unwrap_or(remote).to_string();
            let from_name = envelope
                .str_field("from_name")
                .map(str::to_string)
                .or_else(|| self.host_name(remote))
                .unwrap_or_else(|| "Other device".into());
            let mine = from_id == self.node.endpoint_id();
            let mut message = self.message(&from_id, &from_name, mine, &text);
            agents::label_assistant(&mut message, envelope.payload.get("metadata"));
            self.record(remote, message);
            return;
        }
        let name = self.member_name(remote);
        let conversation = self.conversation_of(role, remote);
        let mut message = self.message(remote, &name, false, &text);
        agents::label_assistant(&mut message, envelope.payload.get("metadata"));
        self.record(&conversation, message);
        if conversation == MY_SPACE {
            drop(self.relay(Some(remote), &text, &name));
        }
    }

    /// Collect recipients under the locks and release them before sending.
    fn relay(&self, except: Option<&str>, text: &str, from_name: &str) -> tokio::task::JoinHandle<Result<(), ApiError>> {
        let envelope = Envelope::new(MessageType::Chat, json!({"message":text,"from_name":from_name,"space":true}));
        let mut sends = tokio::task::JoinSet::new();
        for live in lock(&self.sessions).values() {
            if live.role == SessionRole::Host && live.peer.session().permits("chat") && except != Some(live.remote.as_str()) {
                let (peer, envelope) = (live.peer.clone(), envelope.clone());
                sends.spawn(async move { peer.send_envelope(&envelope).await.map_err(ApiError::from) });
            }
        }
        for (id, sctp) in lock(&self.live_host_sctp).iter() {
            if sctp.session.permits("chat") && except != Some(id.as_str()) {
                let srv = sctp.session.clone();
                let line = format!("{from_name}: {text}");
                sends.spawn(async move { srv.send_chat(&line, None).await });
            }
        }
        let events = self.events.clone();
        let from_host = except.is_none();
        tokio::spawn(async move {
            if sends.is_empty() && from_host {
                return Err(ApiError::new("offline", "No members with chat access are online."));
            }
            let mut failed = 0;
            while let Some(result) = sends.join_next().await {
                if !matches!(result, Ok(Ok(()))) {
                    failed += 1;
                }
            }
            if failed > 0 {
                let _ = events.send(json!({"type":"relay-failed","count":failed}));
                return Err(ApiError::new(
                    "network",
                    "Some members missed the message. Check their connections before retrying.",
                ));
            }
            Ok(())
        })
    }

    fn send_agent_offers(&self, session_id: u64, event_name: &str) {
        // Reserve before reading the permissions, not when the send task runs.
        let (peer, remote, revision) = {
            let mut sessions = lock(&self.sessions);
            let Some(live) = sessions.get_mut(&session_id) else { return };
            live.offers.sent += 1;
            (live.peer.clone(), live.remote.clone(), live.offers.sent)
        };
        let message = Envelope::new(
            MessageType::PeerControl,
            json!({
                "event": event_name,
                "offer_revision": revision,
                "protocol": autoyou_connect::wire::pap::PAP_OFFLINE_PROTOCOL,
                "poppy_version": autoyou_connect::wire::pap::PAP_PROTOCOL_VERSION,
                "peer_name": self.my_name(),
                "host_fingerprint": self.pap.host_fingerprint(),
                "shared_agents": self.agent_offers(&remote),
            }),
        );
        tokio::spawn(async move {
            let _ = peer.send_envelope(&message).await;
        });
    }

    /// Push fresh shared-agent capabilities to every live Connect peer after policy changes.
    pub fn broadcast_pap_offline_bind(&self) {
        let ids: Vec<_> = lock(&self.sessions).keys().copied().collect();
        for id in ids {
            self.send_agent_offers(id, "pap_offline_bind");
        }
    }

    /// Name this device to a server, so its owner can choose which agents the device may use.
    async fn bind_pap_to_server(&self, server: &ServerSession) {
        if self.pap.set_offers(&server.id, &[]) {
            self.broadcast_pap_offline_bind();
        }
        self.send_pap_server_bind(server).await;
    }

    async fn send_pap_server_bind(&self, server: &ServerSession) {
        if !self.pap.is_enabled() {
            return;
        }
        let Some(public_jwk) = self.pap.public_jwk() else { return };
        let bind = json!({
            "peer_name": self.my_name(),
            "peer_public_jwk": public_jwk,
            "transport_mode": "webrtc-dtls13-pq",
        });
        let _ = server.send_pap_control("pap_offline_bind", bind).await;
    }

    /// Re-send `pap_offline_bind` to live connected AutoYou-Servers so refreshed agent grants appear immediately.
    pub fn refresh_pap_server_bindings(&self) {
        if !self.pap.is_enabled() {
            return;
        }
        let servers: Vec<Arc<ServerSession>> = lock(&self.live_servers).values().map(|live| live.server.clone()).collect();
        for server in servers {
            let public_jwk = match self.pap.public_jwk() {
                Some(jwk) => jwk,
                None => return,
            };
            let bind = json!({
                "peer_name": self.my_name(),
                "peer_public_jwk": public_jwk,
                "transport_mode": "webrtc-dtls13-pq",
            });
            tokio::spawn(async move {
                let _ = server.send_pap_control("pap_offline_bind", bind).await;
            });
        }
    }

    /// Wait for `source` to answer `request_id`. Nobody else's answer counts.
    fn pap_waiter(&self, source: &str) -> (String, tokio::sync::oneshot::Receiver<Value>) {
        let request_id = format!("papreq-{}", self.message_id.fetch_add(1, Ordering::Relaxed));
        let (tx, rx) = tokio::sync::oneshot::channel();
        lock(&self.pap_waiters)
            .insert(request_id.clone(), preview::Pending { source: source.to_owned(), reply: tx, preview: None });
        (request_id, rx)
    }

    fn pap_answer(&self, source: &str, payload: &Value) {
        let request_id = payload["request_id"].as_str().unwrap_or_default();
        let mut waiters = lock(&self.pap_waiters);
        if waiters.get(request_id).is_some_and(|w| w.source == source)
            && let Some(w) = waiters.remove(request_id)
        {
            let _ = w.reply.send(payload.clone());
        }
    }

    /// Give up on everything a closed connection still had to answer.
    fn pap_connection_closed(&self, source: &str) {
        lock(&self.pap_waiters).retain(|_, w| w.source != source);
        if self.pap.set_offers(source, &[]) {
            self.broadcast_pap_offline_bind();
        }
    }

    async fn pap_wait(
        &self,
        request_id: &str,
        rx: tokio::sync::oneshot::Receiver<Value>,
        limit: Duration,
    ) -> Result<Value, ApiError> {
        match tokio::time::timeout(limit, rx).await {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(_)) => Err(ApiError::new("offline", "The connection closed before the answer arrived.")),
            Err(_) => {
                lock(&self.pap_waiters).remove(request_id);
                Err(ApiError::new("timeout", "The other device did not answer in time."))
            }
        }
    }

    /// Connected servers that can run shared agents for this device.
    fn pap_agent_servers(&self, agent: &str) -> Vec<(String, Arc<ServerSession>)> {
        lock(&self.live_servers)
            .iter()
            .filter(|(id, _)| self.pap.offers(id, agent))
            .map(|(id, l)| (id.clone(), l.server.clone()))
            .collect()
    }

    /// Run a permitted request on the first connected server that lets this device use the agent.
    async fn run_pap_agent(&self, run: &PermittedRun, peer_name: &str, preview: Preview<'_>) -> (u16, Value) {
        let mut answer =
            (503, json!({"error": "agent_unavailable", "message": "No connected AutoYou server could run this agent."}));
        if run.agent_name == crate::local_model::NAME {
            return match self.pap.ask_model(&run.prompt, Some(&run.peer_id), preview).await {
                Ok(text) => (200, json!({"text":text})),
                Err(e) => (503, json!({"error":e.code,"message":"Local AI did not answer. Ask the owner to check their model."})),
            };
        }
        for (server_id, server) in self.pap_agent_servers(&run.agent_name) {
            let (request_id, rx) = self.pap_waiter(&server_id);
            let request = json!({
                "request_id": request_id,
                "agent_name": run.agent_name,
                "prompt": run.prompt,
                "intent": run.intent,
                "action": run.action,
                "on_behalf_of": peer_name,
                "on_behalf_of_id": run.peer_id,
            });
            if let Err(error) = server.send_pap_control("pap_agent_invoke", request).await {
                lock(&self.pap_waiters).remove(&request_id);
                answer = (503, json!({"error": "agent_unavailable", "message": error.message}));
                continue;
            }
            match self.pap_wait(&request_id, rx, PAP_SERVER_RUN_LIMIT).await {
                Ok(reply) => {
                    let status = reply["status_code"].as_u64().and_then(|s| u16::try_from(s).ok()).unwrap_or(500);
                    answer = (status, reply["body"].clone());
                    // Another server may share this agent with us; any other answer is final.
                    let not_here = ["agent_not_shared", "agent_unavailable", "offline_grant_scope_denied", "pairing_required"];
                    if !answer.1["error"].as_str().is_some_and(|e| not_here.contains(&e)) {
                        return answer;
                    }
                }
                // The run may have happened, so it is not repeated elsewhere.
                Err(error) => return (504, json!({"error": "agent_timeout", "message": error.message})),
            }
        }
        answer
    }

    fn handle_server_pap_event(&self, source_id: &str, event_name: &str, payload: Value) {
        if event_name == "pap_approval_request" {
            let approval_id = payload
                .get("approval_id")
                .or_else(|| payload.get("operation_id"))
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            if !approval_id.is_empty() {
                let now = now_ms();
                let recorded = self.pap.record_pending_approval(PendingPapApproval {
                    approval_id: approval_id.clone(),
                    source: "server".into(),
                    source_id: source_id.to_string(),
                    company_name: payload.get("company_name").and_then(Value::as_str).unwrap_or("AutoYou server").into(),
                    domain: payload.get("domain").and_then(Value::as_str).unwrap_or(source_id).into(),
                    agent_name: payload.get("agent_name").and_then(Value::as_str).unwrap_or("").into(),
                    safety_tier: payload.get("safety_tier").and_then(Value::as_str).unwrap_or("personal_scoped").into(),
                    interface: payload.get("interface").and_then(Value::as_str).unwrap_or("api").into(),
                    operation_id: payload.get("operation_id").and_then(Value::as_str).unwrap_or(&approval_id).into(),
                    revision: payload.get("revision").and_then(Value::as_str).unwrap_or("").into(),
                    summary: payload.get("summary").and_then(Value::as_str).unwrap_or("This action needs your approval").into(),
                    terms: payload.get("terms").cloned().unwrap_or_else(|| json!({})),
                    status: "pending".into(),
                    created_at_ms: now,
                    expires_at_ms: now.saturating_add(900_000),
                    request_hash: String::new(),
                });
                if let Some(item) = recorded {
                    self.emit(json!({"type": "pap_approval", "approval": item}));
                    self.emit(json!({"type": "state"}));
                }
            }
            return;
        }
        if event_name == "pap_approval_result" {
            let aid = payload.get("approval_id").and_then(Value::as_str).unwrap_or_default();
            let status = payload.get("status").and_then(Value::as_str).unwrap_or("completed");
            if self.pap.mark_server_result(source_id, aid, status).is_some() {
                let message = payload.get("message").and_then(Value::as_str).unwrap_or_default();
                self.emit(json!({"type": "pap_approval_result", "approval_id": aid, "status": status, "message": message}));
                self.emit(json!({"type": "state"}));
            }
            return;
        }
        if event_name == "pap_agent_result" {
            self.pap_answer(source_id, &payload);
            return;
        }
        if event_name == "pap_offline_bound" {
            let shared = if payload["agent_invoke"] == true {
                payload["shared_agents"].as_array().cloned().unwrap_or_default()
            } else {
                Vec::new()
            };
            let added_server = self.pap.set_offers(source_id, &shared);
            if added_server {
                self.broadcast_pap_offline_bind();
            }
            let host_name = lock(&self.servers).get(source_id).map(|s| s.name.clone()).unwrap_or_else(|| source_id.to_string());
            let changed = self.pap.record_peer_binding(source_id, &host_name, "webrtc-dtls13-pq", shared);
            if added_server || changed {
                self.emit(json!({"type": "state"}));
            }
        }
    }

    pub async fn pap_invoke_peer_agent(
        &self,
        peer_id: &str,
        agent_name: &str,
        prompt: &str,
        intent: &str,
        action: &str,
        approval_id: Option<&str>,
    ) -> Result<Value, ApiError> {
        self.invoke_with_preview(peer_id, agent_name, prompt, &json!({"intent":intent,"action":action,"approval_id":approval_id}))
            .await
    }

    pub(crate) async fn invoke_with_preview(
        &self,
        peer_id: &str,
        agent_name: &str,
        prompt: &str,
        body: &Value,
    ) -> Result<Value, ApiError> {
        let intent = body["intent"].as_str().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("read");
        let action = body["action"].as_str().unwrap_or_default().trim();
        let approval_id = body["approval_id"].as_str().map(str::trim).filter(|s| !s.is_empty());
        let live_server = lock(&self.live_servers).get(peer_id).map(|live| live.server.clone());
        if let Some(server) = live_server {
            let (req_id, rx) = self.pap_waiter(peer_id);
            let request = json!({
                "request_id": req_id,
                "agent_name": agent_name,
                "prompt": prompt,
                "intent": intent,
                "action": action,
                "approval_id": approval_id,
            });
            if let Err(err) = server.send_pap_control("pap_agent_invoke", request).await {
                lock(&self.pap_waiters).remove(&req_id);
                return Err(err);
            }
            let reply = self.pap_wait(&req_id, rx, PAP_SERVER_RUN_LIMIT).await?;
            let status = reply["status_code"].as_u64().unwrap_or(500);
            let decision = if (200..300).contains(&status) { "allowed" } else { "denied" };
            let reason =
                reply["body"]["error"].as_str().unwrap_or(if decision == "allowed" { "server_ok" } else { "server_error" });
            self.pap.append_audit(peer_id, agent_name, "webrtc-server", intent, decision, reason, prompt);
            self.emit(json!({"type": "state"}));
            return Ok(reply);
        }
        let (sid, peer) = self.session_for(peer_id).ok_or_else(|| ApiError::new("offline", NOT_CONNECTED))?;
        let (req_id, rx) = self.pap_waiter(peer_id);
        let preview = self.want_previews(&req_id, sid, body);
        let env = Envelope::new(
            MessageType::PeerControl,
            json!({
                "event": "pap_agent_invoke",
                "preview":preview,
                "request_id": req_id,
                "agent_name": agent_name,
                "prompt": prompt,
                "intent": intent,
                "action": action,
                "approval_id": approval_id,
            }),
        );
        if let Err(err) = peer.send_envelope(&env).await {
            lock(&self.pap_waiters).remove(&req_id);
            return Err(err.into());
        }
        self.pap_wait(&req_id, rx, PAP_PEER_RUN_LIMIT).await
    }

    /// Use a ticket from another Connect device: connect to that device if
    /// needed, then hand it the ticket. It decides, and it checks the PIN.
    pub async fn pap_redeem_ticket(self: &Arc<Self>, raw: &str, pin: &str, credentials: &Credentials) -> Result<Value, ApiError> {
        let ticket = self.pap.ticket_to_redeem(raw)?;
        let host = ticket.host_endpoint_id.clone().unwrap_or_default();
        if self.session_for(&host).is_none() {
            let link = ticket.connect_ticket.as_deref().ok_or_else(|| {
                ApiError::new("offline", format!("Connect to {} first, then use this invite.", ticket.organization_name))
            })?;
            self.join(link, credentials).await?;
        }
        // The signature covers the device id, so a link that leads elsewhere stops here.
        let (_, peer) = self.session_for(&host).ok_or_else(|| {
            ApiError::new("denied", "This invite leads to a different device than the one that made it. Ask for a new invite.")
        })?;
        let (request_id, rx) = self.pap_waiter(&host);
        let redeem = json!({"event": "pap_ticket_redeem", "request_id": request_id, "ticket": raw.trim(), "pin": pin.trim()});
        if let Err(err) = peer.send_envelope(&Envelope::new(MessageType::PeerControl, redeem)).await {
            lock(&self.pap_waiters).remove(&request_id);
            return Err(err.into());
        }
        let reply = self.pap_wait(&request_id, rx, Duration::from_secs(20)).await?;
        if reply["paired"] != true {
            let message = reply["message"].as_str().unwrap_or("The other device didn't accept this invite. Ask for a new one.");
            return Err(ApiError::new("denied", message.chars().take(200).collect::<String>()));
        }
        self.emit(json!({"type": "state"}));
        Ok(json!({
            "paired": true,
            "conversation": host,
            "peer_name": ticket.organization_name,
            "allowed_agents": reply["allowed_agents"],
        }))
    }

    pub async fn pap_decide_approval(&self, approval_id: &str, decision: &str) -> Result<Value, ApiError> {
        let approved = matches!(decision.trim().to_ascii_lowercase().as_str(), "approve" | "approved");
        let item = self.pap.decide_approval(approval_id, approved)?;
        let final_status = item.status.clone();
        if item.source == "server" {
            let live_srv = lock(&self.live_servers).get(&item.source_id).map(|l| l.server.clone());
            let decision = json!({
                "approval_id": item.approval_id,
                "decision": final_status,
                "approver": "user",
                "input_type": "tap",
            });
            let sent = match live_srv {
                Some(srv) => srv.send_pap_control("pap_approval_decision", decision).await,
                None => Err(ApiError::new("offline", "The AutoYou server that asked is not connected. Reconnect, then answer.")),
            };
            if let Err(error) = sent {
                self.pap.reopen_approval(approval_id);
                return Err(error);
            }
        } else if item.source == "peer"
            && let Some((_, peer)) = self.session_for(&item.source_id)
        {
            let notify = Envelope::new(
                MessageType::PeerControl,
                json!({
                    "event": "pap_approval_result",
                    "approval_id": item.approval_id,
                    "operation_id": item.operation_id,
                    "status": final_status,
                    "agent_name": item.agent_name,
                }),
            );
            let _ = peer.send_envelope(&notify).await;
        }
        self.pap.append_audit("owner", &item.agent_name, "ui", "approval", &final_status, &item.operation_id, &item.summary);
        self.emit(json!({"type": "pap_approval_result", "approval_id": approval_id, "status": final_status}));
        self.emit(json!({"type": "state"}));
        Ok(json!({"approval_id": approval_id, "status": final_status, "source": item.source}))
    }

    fn on_peer_control(self: &Arc<Self>, session_id: u64, role: SessionRole, remote: &str, envelope: &Envelope) {
        let event_name = envelope.str_field("event");
        match (role, event_name) {
            (SessionRole::Host, Some("hello")) => self.broadcast_presence(),
            (SessionRole::Client, Some("presence")) => {
                let members: Vec<Value> = envelope
                    .payload
                    .get("members")
                    .and_then(Value::as_array)
                    .map(|members| members.iter().take(256).cloned().collect())
                    .unwrap_or_default();
                lock(&self.presence).insert(remote.to_string(), members);
                self.emit(json!({"type": "presence", "conversation": remote}));
            }
            (_, Some("pap_offline_bind" | "pap_offline_bind_ack")) => {
                let transport = {
                    let mut sessions = lock(&self.sessions);
                    let Some((&id, live)) = sessions.iter_mut().rev().find(|(_, live)| live.remote == remote) else { return };
                    if id != session_id || !live.offers.accept(envelope.payload.get("offer_revision")) {
                        return;
                    }
                    live.peer.transport().to_string()
                };
                let peer_name = envelope
                    .str_field("peer_name")
                    .map(str::to_string)
                    .or_else(|| self.peer_name(remote))
                    .unwrap_or_else(|| short_id(remote));
                let shared = envelope.payload.get("shared_agents").and_then(Value::as_array).cloned().unwrap_or_default();
                self.pap.record_peer_binding(remote, &peer_name, &transport, shared);
                if event_name == Some("pap_offline_bind") && self.pap.is_enabled() {
                    self.send_agent_offers(session_id, "pap_offline_bind_ack");
                }
                self.emit(json!({"type": "state"}));
            }
            (_, Some("pap_agent_progress")) => self.receive_preview(session_id, remote, envelope),
            (_, Some("connect_agent_result")) => {
                self.pap_answer(remote, &Value::Object(envelope.payload.clone()));
            }
            (_, Some("connect_agent_request")) => {
                self.incoming_library(session_id, remote, envelope, false);
            }
            (_, Some("pap_agent_invoke"))
                if envelope.str_field("agent_name").is_some_and(|s| s.starts_with(crate::library::PREFIX)) =>
            {
                self.incoming_library(session_id, remote, envelope, true);
            }
            (_, Some("pap_agent_invoke")) => {
                let req_id = envelope.str_field("request_id").unwrap_or_default().to_string();
                let agent_name = envelope.str_field("agent_name").unwrap_or_default().to_string();
                let prompt = envelope.str_field("prompt").unwrap_or_default().to_string();
                let intent = envelope.str_field("intent").unwrap_or_default().to_string();
                let action = envelope.str_field("action").unwrap_or_default().to_string();
                let approval_id = envelope.str_field("approval_id").map(str::to_string);
                let live_peer = self.session_for(remote).map(|(_, p)| p);
                let has_pap_scope = if role == SessionRole::Host {
                    let session_has = live_peer
                        .as_ref()
                        .is_some_and(|p| p.session().remote_scopes().iter().any(|s| s == autoyou_connect::wire::scope::PAP));
                    let grant_has = self
                        .node
                        .host()
                        .peers()
                        .into_iter()
                        .find(|(id, _)| id == remote)
                        .map(|(_, rec)| rec.grant.scopes.iter().any(|s| s == autoyou_connect::wire::scope::PAP))
                        .unwrap_or(session_has);
                    session_has && grant_has
                } else {
                    true
                };
                let peer_name = self.peer_name(remote).unwrap_or_else(|| short_id(remote));
                let outcome = self.pap.evaluate_incoming_invoke(
                    remote,
                    &peer_name,
                    has_pap_scope,
                    &agent_name,
                    &prompt,
                    &intent,
                    &action,
                    approval_id.as_deref(),
                    if agent_name.trim().eq_ignore_ascii_case(crate::local_model::NAME) {
                        self.pap.local_model().is_some()
                    } else {
                        !self.pap_agent_servers(&agent_name.trim().to_ascii_lowercase()).is_empty()
                    },
                );
                let reply_payload = match outcome {
                    InvokeEvalOutcome::Allowed(run) => {
                        let engine = self.clone();
                        let wants_preview = envelope.payload.get("preview") == Some(&Value::Bool(true));
                        tokio::spawn(async move {
                            let preview = Preview::remote(
                                &engine,
                                session_id,
                                &run.peer_id,
                                &req_id,
                                run.max_response_bytes,
                                wants_preview,
                            );
                            let (status, body) = engine.run_pap_agent(&run, &peer_name, preview).await;
                            let (status, body) = engine.pap.finish_run(&run, status, &body);
                            engine.emit(json!({"type": "state"}));
                            if let Some((_, peer)) = engine.session_for(&run.peer_id).filter(|(id, _)| *id == session_id) {
                                let reply = json!({"event": "pap_agent_result", "request_id": req_id, "status_code": status, "body": body});
                                let _ = peer.send_envelope(&Envelope::new(MessageType::PeerControl, reply)).await;
                            }
                        });
                        return;
                    }
                    InvokeEvalOutcome::ApprovalRequired { approval, challenge } => {
                        if let Some(approval) = approval {
                            self.emit(json!({"type": "pap_approval", "approval": approval}));
                            self.emit(json!({"type": "state"}));
                        }
                        json!({
                            "event": "pap_agent_result",
                            "request_id": req_id,
                            "status_code": 403,
                            "body": challenge,
                        })
                    }
                    InvokeEvalOutcome::Denied { status_code, error, message } => json!({
                        "event": "pap_agent_result",
                        "request_id": req_id,
                        "status_code": status_code,
                        "body": {"error": error, "message": message},
                    }),
                };
                if let Some(peer) = live_peer {
                    let reply_env = Envelope::new(MessageType::PeerControl, reply_payload);
                    tokio::spawn(async move {
                        let _ = peer.send_envelope(&reply_env).await;
                    });
                }
            }
            (SessionRole::Host, Some("pap_ticket_redeem")) => {
                let peer_name = self.peer_name(remote).unwrap_or_else(|| short_id(remote));
                let Some((_, peer)) = self.session_for(remote) else { return };
                let has_scope = peer.session().remote_scopes().iter().any(|s| s == autoyou_connect::wire::scope::PAP);
                let outcome = if !self.pap.is_enabled() || !has_scope {
                    // The other device shows this to its user, so "this device" is the one that asked.
                    Err(ApiError::new(
                        "denied",
                        "The other device doesn't share Personal Agents with this device. Ask its owner to allow it.",
                    ))
                } else {
                    self.pap.accept_ticket(
                        envelope.str_field("ticket").unwrap_or_default(),
                        remote,
                        &peer_name,
                        peer.transport(),
                        envelope.str_field("pin").unwrap_or_default(),
                    )
                };
                let mut reply = match outcome {
                    Ok(rec) => {
                        self.broadcast_pap_offline_bind();
                        json!({"paired": true, "allowed_agents": rec.allowed_agents})
                    }
                    Err(error) => json!({"paired": false, "error": error.code, "message": error.message}),
                };
                reply["event"] = json!("pap_ticket_result");
                reply["request_id"] = json!(envelope.str_field("request_id").unwrap_or_default());
                self.emit(json!({"type": "state"}));
                tokio::spawn(async move {
                    let _ = peer.send_envelope(&Envelope::new(MessageType::PeerControl, reply)).await;
                });
            }
            (_, Some("pap_ticket_result")) => {
                self.pap_answer(remote, &Value::Object(envelope.payload.clone()));
            }
            (_, Some("pap_agent_result")) => {
                let clean = autoyou_connect::wire::pap::sanitize_pap_value(&Value::Object(envelope.payload.clone()));
                self.pap_answer(remote, &clean);
                self.emit(json!({"type": "pap_agent_result", "remote": remote, "payload": clean}));
            }
            (_, Some("pap_approval_result")) => {
                let clean = autoyou_connect::wire::pap::sanitize_pap_value(&Value::Object(envelope.payload.clone()));
                self.emit(json!({"type": "pap_peer_approval_result", "remote": remote, "payload": clean}));
            }
            (_, Some("agents_request")) => {
                let payload = Value::Object(envelope.payload.clone());
                if let Some(reply) = crate::server_client::build_agents_reply(&payload)
                    && let Some((_, peer)) = self.session_for(remote)
                {
                    tokio::spawn(async move {
                        let _ = peer.send_envelope(&Envelope::new(MessageType::PeerControl, reply)).await;
                    });
                }
            }
            _ => {}
        }
    }

    /// Members of the space this device hosts: itself plus live visitors.
    pub fn my_members(&self) -> Vec<Value> {
        let mut members = vec![json!({"id": self.node.endpoint_id(), "name": self.my_name(), "host": true})];
        let mut seen = HashSet::new();
        for live in lock(&self.sessions).values() {
            if live.role == SessionRole::Host && seen.insert(live.remote.clone()) {
                members.push(json!({
                    "id": live.remote,
                    "name": self.member_name(&live.remote),
                    "host": false,
                }));
            }
        }
        for (id, sctp) in lock(&self.live_host_sctp).iter() {
            if seen.insert(id.clone()) {
                members.push(json!({
                    "id": id,
                    "name": sctp.sender_label,
                    "host": false,
                }));
            }
        }
        members
    }

    fn broadcast_presence(&self) {
        if !self.space_enabled() {
            return;
        }
        let members: Vec<_> = self.my_members().iter().map(|m| json!({"name":m["name"],"host":m["host"]})).collect();
        let envelope = Envelope::new(MessageType::PeerControl, json!({"event": "presence", "members": members}));
        for live in lock(&self.sessions).values() {
            if live.role == SessionRole::Host && live.peer.session().permits("chat") {
                let (peer, envelope) = (live.peer.clone(), envelope.clone());
                tokio::spawn(async move {
                    let _ = peer.send_envelope(&envelope).await;
                });
            }
        }
        self.emit(json!({"type": "presence", "conversation": MY_SPACE}));
    }

    fn on_call(&self, id: u64, role: SessionRole, remote: &str, call: CallEvent) {
        if !call.is_valid() {
            return;
        }
        let name = if role == SessionRole::Client { self.host_name(remote) } else { self.peer_name(remote) };
        let event = json!({
            "type": "call", "session": id, "remote": remote, "name": name,
            "conversation": remote, "event": call,
        });
        // Serialize the synchronous broadcast with local retirement and the dashboard snapshot.
        let mut pending = lock(&self.pending_calls);
        if pending.update(id, &call, &event["event"]) {
            self.emit(event);
        }
    }

    /// A browser answer launch must still refer to the invitation the user selected.
    pub fn can_answer_call(&self, session: u64, call_id: &str) -> bool {
        let live = self.session(session).is_some_and(|peer| !peer.is_closed())
            || self.server_by_session_num(session).is_some_and(|server| !server.is_closed());
        live && lock(&self.pending_calls).can_answer(session, call_id)
    }

    pub fn clear_pending_call(&self, session: u64) {
        lock(&self.pending_calls).remove(&session);
    }

    pub fn session(&self, id: u64) -> Option<PeerSession> {
        lock(&self.sessions).get(&id).map(|live| live.peer.clone())
    }

    fn server_by_session_num(&self, id: u64) -> Option<Arc<ServerSession>> {
        lock(&self.live_servers)
            .values()
            .find(|s| s.session_num == id)
            .map(|s| s.server.clone())
            .or_else(|| lock(&self.live_host_sctp).values().find(|s| s.session_num == id).map(|s| s.session.clone()))
    }

    /// The live session for a conversation: a joined host, or a visitor.
    pub fn session_for(&self, conversation: &str) -> Option<(u64, PeerSession)> {
        lock(&self.sessions).iter().rev().find(|(_, live)| live.remote == conversation).map(|(id, live)| (*id, live.peer.clone()))
    }

    pub async fn chat(&self, conversation: &str, text: &str) -> Result<Value, ApiError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(ApiError::invalid("Type a message first."));
        }
        let max_chars = if conversation.starts_with("server:") { 64_000 } else { 8_000 };
        if text.chars().count() > max_chars {
            return Err(ApiError::invalid("That message is too long. Shorten it, or send it in parts."));
        }
        let me = self.node.endpoint_id();
        let name = self.my_name();
        if conversation == MY_SPACE {
            self.relay(None, text, &name).await.map_err(|_| ApiError::new("network", "The space stopped sending."))??;
        } else if conversation.starts_with("server:") {
            let srv = lock(&self.live_servers)
                .get(conversation)
                .map(|s| s.server.clone())
                .ok_or_else(|| ApiError::new("offline", "This device isn't connected right now. Reconnect, then try again."))?;
            srv.send_chat_with_sender(text, Some(&name), None).await?;
        } else if conversation.starts_with("sctp:") {
            let srv = lock(&self.live_host_sctp)
                .get(conversation)
                .map(|s| s.session.clone())
                .ok_or_else(|| ApiError::new("offline", "That device is no longer connected. Ask its owner to connect again."))?;
            srv.send_chat_with_sender(text, Some(&name), None).await?;
        } else {
            let (_, peer) = self
                .session_for(conversation)
                .ok_or_else(|| ApiError::new("offline", "Not connected right now. Reconnect, then send it again."))?;
            peer.chat(text).await?;
        }
        let message = self.message(&me, &name, true, text);
        self.record(conversation, message.clone());
        Ok(message)
    }

    /// Send a file or media item from disk to a peer, a space, or a connected `AutoYou-Server`.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_file_path(
        self: &Arc<Self>,
        conversation: &str,
        source_path: PathBuf,
        explicit_name: Option<String>,
        explicit_mime: Option<String>,
        explicit_kind: Option<String>,
        caption: String,
        duration_ms: Option<u64>,
    ) -> Result<Value, ApiError> {
        if !source_path.is_file() {
            return Err(ApiError::invalid("That file couldn't be found. Choose it again."));
        }
        let raw_name = explicit_name
            .filter(|s| !s.trim().is_empty())
            .or_else(|| source_path.file_name().and_then(|n| n.to_str()).map(str::to_string))
            .unwrap_or_else(|| "attachment".into());
        let filename = sanitize_filename(&raw_name);
        let (mime, media_kind) = infer_mime_and_kind(&filename, explicit_mime.as_deref(), explicit_kind.as_deref());
        let caption: String = caption.trim().chars().take(2000).collect();
        let my_id = self.node.endpoint_id();
        let my_name = self.my_name();

        if conversation.starts_with("server:") || conversation.starts_with("sctp:") {
            let srv = if conversation.starts_with("server:") {
                lock(&self.live_servers).get(conversation).map(|s| s.server.clone())
            } else {
                lock(&self.live_host_sctp).get(conversation).map(|s| s.session.clone())
            }
            .ok_or_else(|| ApiError::new("offline", NOT_CONNECTED))?;
            let engine = self.clone();
            let conv = conversation.to_string();
            let item = srv
                .send_file(
                    self.transfers.clone(),
                    source_path,
                    filename,
                    mime,
                    media_kind,
                    caption,
                    duration_ms,
                    my_id,
                    my_name,
                    move |ev| engine.emit(ev),
                )
                .await?;
            let msg = self.attachment_message(&item);
            self.record(&conv, msg);
            return Ok(item.to_public_json());
        }

        let (size, sha256) = sha256_file(&source_path).await?;
        let transfer_id = new_transfer_id();

        if conversation == MY_SPACE {
            let item = TransferItem {
                id: transfer_id,
                conversation: MY_SPACE.into(),
                direction: "upload".into(),
                filename,
                mime,
                media_kind,
                size,
                transferred: size,
                speed_bps: 0,
                status: "completed".into(),
                sha256,
                // Your own copy: nothing has been sent or checked yet.
                verified: false,
                from_id: my_id,
                from_name: my_name,
                mine: true,
                caption,
                duration_ms,
                error: None,
                at_ms: now_ms(),
                local_path: Some(source_path.clone()),
            };
            let pub_json = self.transfers.upsert(item.clone());
            self.emit(json!({"type": "transfer", "transfer": pub_json}));
            let msg = self.attachment_message(&item);
            self.record(MY_SPACE, msg);
            self.relay_space_file(None, &item, source_path);
            return Ok(pub_json);
        }

        let (_, peer) = self.session_for(conversation).ok_or_else(|| ApiError::new("offline", NOT_CONNECTED))?;
        let cancel_rx = self.transfers.register_cancel(&transfer_id);
        let item = TransferItem {
            id: transfer_id.clone(),
            conversation: conversation.to_string(),
            direction: "upload".into(),
            filename: filename.clone(),
            mime: mime.clone(),
            media_kind: media_kind.clone(),
            size,
            transferred: 0,
            speed_bps: 0,
            status: "sending".into(),
            sha256: sha256.clone(),
            verified: false,
            from_id: my_id.clone(),
            from_name: my_name.clone(),
            mine: true,
            caption: caption.clone(),
            duration_ms,
            error: None,
            at_ms: now_ms(),
            local_path: Some(source_path.clone()),
        };
        let pub_json = self.transfers.upsert(item.clone());
        self.emit(json!({"type": "transfer", "transfer": pub_json}));
        let msg = self.attachment_message(&item);
        self.record(conversation, msg);

        let spec = OutgoingSpec {
            id: transfer_id.clone(),
            conversation: conversation.to_string(),
            source_path,
            filename,
            mime,
            media_kind,
            size,
            sha256,
            from_id: my_id,
            from_name: my_name,
            caption,
            space: false,
            duration_ms,
        };
        let engine = self.clone();
        let conv = conversation.to_string();
        let session = peer.session().clone();
        tokio::spawn(async move {
            let emit_engine = engine.clone();
            let res = send_stream(engine.transfers.clone(), session, spec, cancel_rx, move |ev| emit_engine.emit(ev)).await;
            engine.transfers.finish_cancel(&transfer_id);
            match res {
                Ok(completed) => {
                    let updated_msg = engine.attachment_message(&completed);
                    engine.record(&conv, updated_msg);
                }
                Err(err) => {
                    if let Some(updated) = engine.transfers.update(&transfer_id, |it| {
                        it.status = if err.code == "cancelled" { "cancelled".into() } else { "failed".into() };
                        it.speed_bps = 0;
                        it.error = Some(err.message.clone());
                    }) {
                        engine.emit(json!({"type": "transfer", "transfer": updated}));
                    }
                    if let Some(failed_item) = engine.transfers.get(&transfer_id) {
                        engine.record(&conv, engine.attachment_message(&failed_item));
                    }
                }
            }
        });
        Ok(pub_json)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn send_file_bytes(
        self: &Arc<Self>,
        conversation: &str,
        filename: &str,
        bytes: &[u8],
        mime: Option<String>,
        media_kind: Option<String>,
        caption: String,
        duration_ms: Option<u64>,
    ) -> Result<Value, ApiError> {
        let staged = self.transfers.stage_bytes(filename, bytes).await?;
        self.send_file_path(conversation, staged, Some(filename.to_string()), mime, media_kind, caption, duration_ms).await
    }

    pub async fn call(&self, session: u64, event: CallEvent) -> Result<(), ApiError> {
        if !event.is_valid() {
            return Err(ApiError::invalid("Invalid call control message"));
        }
        let server = self.server_by_session_num(session).filter(|srv| !srv.is_closed());
        let peer = self.session(session).filter(|peer| !peer.is_closed());
        if server.is_none() && peer.is_none() {
            return Err(ApiError::new("offline", NOT_CONNECTED));
        }
        // An AutoYou server reaches Connect over a data channel only and has no
        // handler for Connect's call signalling, so it could never answer. A Peer
        // Link reaches another Connect app, which does.
        if server.as_ref().is_some_and(|srv| srv.pairing_mode != "peer_link") {
            return Err(ApiError::invalid(SERVER_CALLS_UNAVAILABLE));
        }
        if !lock(&self.pending_calls).local(session, &event) {
            return Err(ApiError::invalid("This call has already ended."));
        }
        if let Some(srv) = server {
            srv.send_call(&event).await?;
        } else if let Some(peer) = peer {
            peer.call(&event).await?;
        }
        Ok(())
    }

    /// Open a host's shared app (or an AutoYou-Server HTTP-via-SCTP web proxy) on a local port and return its URL.
    pub async fn open_app(&self, conversation: &str, service: &str) -> Result<String, ApiError> {
        if conversation.starts_with("server:") || conversation.starts_with("sctp:") {
            let srv = if conversation.starts_with("server:") {
                lock(&self.live_servers).get(conversation).map(|s| s.server.clone())
            } else {
                lock(&self.live_host_sctp).get(conversation).map(|s| s.session.clone())
            }
            .ok_or_else(|| ApiError::new("offline", NOT_CONNECTED))?;
            if srv.pairing_mode == "peer_link" && !srv.remote_can_browse() {
                return Err(ApiError::invalid("The other device isn't sharing any apps right now."));
            }
            let (url, token) = srv.ensure_web_proxy(&self.own_ports).await?;
            if let Some(entry) = lock(&self.live_servers).get_mut(conversation) {
                entry.proxy_url = Some(url.clone());
                entry.proxy_token = Some(token);
            }
            self.emit(json!({"type": "state"}));
            return Ok(url);
        }
        let (id, peer) = self.session_for(conversation).ok_or_else(|| ApiError::new("offline", NOT_CONNECTED))?;
        if let Some(url) =
            lock(&self.sessions).get(&id).and_then(|live| live.forwards.iter().find(|f| f.service == service).map(|f| f.url()))
        {
            return Ok(url);
        }
        let local = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let forward = autoyou_connect::http::forward(peer.session().clone(), service, local).await?;
        let url = forward.url();
        lock(&self.own_ports).push(forward.local_addr.port());
        if let Some(live) = lock(&self.sessions).get_mut(&id) {
            live.forwards.push(forward);
        }
        self.emit(json!({"type": "state"}));
        Ok(url)
    }

    /// Join from a Connect link, an AutoYou-Server `/otp` / URL (WebRTC SCTP), or an Iroh pairing answer.
    pub async fn join(self: &Arc<Self>, link: &str, credentials: &Credentials) -> Result<Value, ApiError> {
        if !self.settings().joins_outgoing() {
            return Err(ApiError::invalid(NEEDS_JOIN_ROLE));
        }
        if inspect_server_input(link).is_some() {
            let pw = credentials.password.as_ref().map(|z| z.as_str()).unwrap_or_default();
            let code = credentials.totp.as_deref().unwrap_or_default();
            return self.join_autoyou_server(link, pw, code).await;
        }
        let host = if link.trim().starts_with('{') {
            autoyou_connect::wire::grant::PairingAnswer::from_json(link.trim(), &self.node.endpoint_id(), now_ms())
                .map_err(ConnectError::from)?
                .endpoint_id
        } else {
            ConnectTicket::decode(link.trim()).and_then(|t| t.endpoint_id()).map_err(ConnectError::from)?
        };
        let attempt = {
            let mut pending = lock(&self.joining);
            if self.joined(&host) {
                return Ok(json!({"conversation": host, "already": true}));
            }
            self.reserve(&mut pending, &host)?
        };
        attempt.run(self.node.join_quic(link, credentials), false).await
    }

    pub async fn join_autoyou_server(self: &Arc<Self>, raw: &str, password: &str, code: &str) -> Result<Value, ApiError> {
        self.connect_server(raw, password, code, None).await
    }

    async fn connect_server(
        self: &Arc<Self>,
        raw: &str,
        password: &str,
        code: &str,
        attempt: Option<&recovery::Attempt>,
    ) -> Result<Value, ApiError> {
        let (server_url, otp) = resolve_server_credentials(raw, password, code)?;
        let session_num = self.next_id.fetch_add(1, Ordering::Relaxed);
        let ice = self.settings().ice_servers;
        let client_id = format!("connect-{}", short_id(&self.node.endpoint_id()));
        let my_name = self.my_name();

        let cb_engine_chat = Arc::downgrade(self);
        let cb_engine_call = Arc::downgrade(self);
        let cb_engine_rtt = Arc::downgrade(self);
        let cb_engine_tx = Arc::downgrade(self);
        let cb_engine_close = Arc::downgrade(self);
        let cb_engine_pap = Arc::downgrade(self);
        let server_id_cell: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
        let sid_chat = server_id_cell.clone();
        let sid_call = server_id_cell.clone();
        let sid_rtt = server_id_cell.clone();
        let sid_tx = server_id_cell.clone();
        let sid_close = server_id_cell.clone();
        let sid_pap = server_id_cell.clone();

        let callbacks = Arc::new(ServerCallbacks {
            on_chat: Box::new(move |sender_name, text, payload| {
                if let Some(eng) = cb_engine_chat.upgrade() {
                    let conv = lock(&sid_chat).clone();
                    if !conv.is_empty() && !text.trim().is_empty() {
                        eng.server_chat(&conv, &sender_name, &text, &payload);
                    }
                }
            }),
            on_call: Box::new(move |call| {
                if let Some(eng) = cb_engine_call.upgrade() {
                    let conv = lock(&sid_call).clone();
                    if !conv.is_empty() {
                        eng.on_call(session_num, SessionRole::Client, &conv, call);
                    }
                }
            }),
            on_rtt: Box::new(move |ms| {
                if let Some(eng) = cb_engine_rtt.upgrade() {
                    let conv = lock(&sid_rtt).clone();
                    eng.emit(json!({"type": "rtt", "session": session_num, "remote": conv, "rtt_ms": ms}));
                }
            }),
            on_transfer: Box::new(move |pub_json| {
                if let Some(eng) = cb_engine_tx.upgrade() {
                    let conv = lock(&sid_tx).clone();
                    if pub_json.get("status").and_then(Value::as_str) == Some("completed")
                        && pub_json.get("direction").and_then(Value::as_str) == Some("download")
                        && let Some(tid) = pub_json.get("id").and_then(Value::as_str)
                        && let Some(item) = eng.transfers.get(tid)
                    {
                        let msg = eng.attachment_message(&item);
                        eng.record(&conv, msg);
                    }
                    eng.emit(json!({"type": "transfer", "transfer": pub_json}));
                }
            }),
            on_closed: Box::new(move |reason| {
                if let Some(eng) = cb_engine_close.upgrade() {
                    eng.library.disconnect(session_num);
                    let conv = lock(&sid_close).clone();
                    lock(&eng.pending_calls).remove(&session_num);
                    if !eng.remove_server_session(&conv, session_num) {
                        return;
                    }
                    eng.pap_connection_closed(&conv);
                    lock(&eng.statuses).insert(
                        conv.clone(),
                        HostStatus {
                            status: "needs_invite",
                            attempt: 0,
                            next_at: Instant::now() + Duration::from_secs(60),
                            error: Some("To reconnect, get a new pairing code from the server, or enter the 6-digit code from your authenticator app.".into()),
                        },
                    );
                    eng.emit(json!({"type": "closed", "session": session_num, "remote": conv, "reason": reason}));
                    eng.emit(json!({"type": "state"}));
                }
            }),
            local_scopes: vec!["chat".into(), "files".into(), "media".into(), "pap".into()],
            on_http_request: None,
            on_pap_event: Some(Box::new(move |ev_name, payload| {
                if let Some(eng) = cb_engine_pap.upgrade() {
                    let conv = lock(&sid_pap).clone();
                    if !conv.is_empty() {
                        eng.handle_server_pap_event(&conv, &ev_name, payload);
                    }
                }
            })),
            on_peer_control: None,
        });

        let connect = PendingServerSession::connect(
            &server_url,
            &otp,
            password,
            &client_id,
            &my_name,
            &ice,
            &self.state_dir,
            self.transfers.clone(),
            callbacks,
        );
        let pending = match attempt {
            Some(attempt) => tokio::select! {
                biased;
                _ = attempt.stop.notified() => return Err(recovery::cancelled()),
                result = connect => result?,
            },
            None => connect.await?,
        };
        let srv = &pending.session;
        let conv_id = srv.id.clone();
        if attempt.is_some_and(|attempt| attempt.host != conv_id) {
            srv.close("different computer");
            return Err(ApiError::new("needs_invite", "A different computer answered. Check its address before pairing again."));
        }
        let (proxy_url, proxy_token) =
            srv.ensure_web_proxy(&self.own_ports).await.map(|(u, t)| (Some(u), Some(t))).unwrap_or((None, None));
        {
            let joining = lock(&self.joining);
            if !self.settings().joins_outgoing() || attempt.is_some_and(|attempt| !attempt.current(&joining)) {
                srv.close("connection cancelled");
                return Err(recovery::cancelled());
            }
            if let Err(error) = self.resume_host(&conv_id) {
                srv.close("could not resume");
                return Err(error);
            }
            *lock(&server_id_cell) = conv_id.clone();
            let live = LiveServer { session_num, server: srv.clone(), proxy_url, proxy_token };
            let previous = lock(&self.live_servers).insert(conv_id.clone(), live);
            if let Some(prev) = previous {
                prev.server.close("replaced by new session");
            }
            lock(&self.statuses).remove(&conv_id);
            let mut map = lock(&self.servers);
            let now = now_ms();
            let paired_at = map.get(&conv_id).map(|s| s.paired_at_ms).unwrap_or(now);
            map.insert(
                conv_id.clone(),
                SavedServer {
                    id: conv_id.clone(),
                    name: srv.server_name.clone(),
                    url: srv.server_url.clone(),
                    pairing_mode: srv.pairing_mode.clone(),
                    paired_at_ms: paired_at,
                    last_seen_ms: now,
                },
            );
            save_servers(&self.state_dir.join("servers.json"), &map);
        }
        let srv = pending.start();
        self.bind_pap_to_server(&srv).await;
        self.emit(json!({"type": "session", "session": session_num, "role": "client", "remote": conv_id}));
        self.emit(json!({"type": "state"}));
        Ok(json!({
            "conversation": conv_id,
            "session": session_num,
            "transport": srv.transport_path(),
            "pairing_mode": srv.pairing_mode,
        }))
    }

    /// Attach a client-side WebRTC DTLS 1.3 session established via Auto Pair,
    /// Local Pair, Telegram Link, Cloud Pair, or Bluetooth Pair.
    pub async fn attach_paired_client_session(
        self: &Arc<Self>,
        res: AutoPairClientResult,
        server_url: String,
    ) -> Result<Value, ApiError> {
        let session_num = self.next_id.fetch_add(1, Ordering::Relaxed);
        let conv_id =
            if res.server_id.starts_with("server:") { res.server_id.clone() } else { format!("server:{}", res.server_id) };
        let cb_engine_chat = Arc::downgrade(self);
        let cb_engine_call = Arc::downgrade(self);
        let cb_engine_rtt = Arc::downgrade(self);
        let cb_engine_tx = Arc::downgrade(self);
        let cb_engine_close = Arc::downgrade(self);
        let cb_engine_pap = Arc::downgrade(self);
        let cb_engine_pc = Arc::downgrade(self);
        let cid_chat = conv_id.clone();
        let cid_call = conv_id.clone();
        let cid_rtt = conv_id.clone();
        let cid_tx = conv_id.clone();
        let cid_close = conv_id.clone();
        let cid_pap = conv_id.clone();
        let cid_pc = conv_id.clone();

        let callbacks = Arc::new(ServerCallbacks {
            on_chat: Box::new(move |sender_name, text, payload| {
                if let Some(eng) = cb_engine_chat.upgrade()
                    && !text.trim().is_empty()
                {
                    eng.server_chat(&cid_chat, &sender_name, &text, &payload);
                    eng.maybe_answer(session_num, &cid_chat, &text, &payload);
                }
            }),
            on_call: Box::new(move |call| {
                if let Some(eng) = cb_engine_call.upgrade() {
                    eng.on_call(session_num, SessionRole::Client, &cid_call, call);
                }
            }),
            on_rtt: Box::new(move |ms| {
                if let Some(eng) = cb_engine_rtt.upgrade() {
                    eng.emit(json!({"type": "rtt", "session": session_num, "remote": cid_rtt, "rtt_ms": ms}));
                }
            }),
            on_transfer: Box::new(move |pub_json| {
                if let Some(eng) = cb_engine_tx.upgrade() {
                    if pub_json.get("status").and_then(Value::as_str) == Some("completed")
                        && pub_json.get("direction").and_then(Value::as_str) == Some("download")
                        && let Some(tid) = pub_json.get("id").and_then(Value::as_str)
                        && let Some(item) = eng.transfers.get(tid)
                    {
                        let msg = eng.attachment_message(&item);
                        eng.record(&cid_tx, msg);
                    }
                    eng.emit(json!({"type": "transfer", "transfer": pub_json}));
                }
            }),
            on_closed: Box::new(move |reason| {
                if let Some(eng) = cb_engine_close.upgrade() {
                    eng.library.disconnect(session_num);
                    lock(&eng.pending_calls).remove(&session_num);
                    if !eng.remove_server_session(&cid_close, session_num) {
                        return;
                    }
                    eng.pap_connection_closed(&cid_close);
                    lock(&eng.statuses).insert(
                        cid_close.clone(),
                        HostStatus {
                            status: "offline",
                            attempt: 0,
                            next_at: Instant::now() + Duration::from_secs(60),
                            error: Some("The connection ended. Connect again from Ways to connect.".into()),
                        },
                    );
                    eng.emit(json!({"type": "closed", "session": session_num, "remote": cid_close, "reason": reason}));
                    eng.emit(json!({"type": "state"}));
                }
            }),
            local_scopes: if res.pairing_mode == "peer_link" {
                self.pairing_defaults()
            } else {
                vec!["chat".into(), "files".into(), "media".into(), "pap".into()]
            },
            on_http_request: (res.pairing_mode == "peer_link").then(|| self.sctp_http_handler()),
            on_pap_event: Some(Box::new(move |ev_name, payload| {
                if let Some(eng) = cb_engine_pap.upgrade() {
                    eng.handle_server_pap_event(&cid_pap, &ev_name, payload);
                }
            })),
            on_peer_control: Some(Box::new(move |_payload| {
                if let Some(eng) = cb_engine_pc.upgrade() {
                    let cid = cid_pc.clone();
                    tokio::spawn(async move {
                        eng.sync_peer_link_proxy(&cid).await;
                    });
                }
            })),
        });

        let pending = PendingServerSession::from_established_channel(
            conv_id.clone(),
            res.server_name,
            server_url,
            res.session_id,
            res.pairing_mode,
            res.peer,
            res.channel,
            self.transfers.clone(),
            callbacks,
        )
        .await?;
        let srv = &pending.session;

        let is_peer_link = srv.pairing_mode == "peer_link";
        if is_peer_link {
            let _ = srv
                .send_peer_control(json!({
                    "event": "peer_hello",
                    "protocol": autoyou_connect_pairing::peer_link::PEER_LINK_PROTOCOL_VERSION,
                    "device_id": self.node.endpoint_id(),
                    "device_name": self.my_name(),
                    "platform": autoyou_connect_pairing::peer_link::current_platform_name(),
                    "requested": ["browser", "chat", "downstream_media", "peer_media"],
                    "call_signaling": "media_signal",
                    "can_serve_browser": false,
                    "shared_apps": [],
                    "has_internet_proxy": false,
                }))
                .await;
        }

        if let Some(prev) = lock(&self.live_servers).remove(&conv_id) {
            prev.server.close("replaced by new session");
        }
        let (proxy_url, proxy_tok) = if is_peer_link && !srv.remote_can_browse() {
            (None, None)
        } else {
            srv.ensure_web_proxy(&self.own_ports).await.map(|(u, t)| (Some(u), Some(t))).unwrap_or((None, None))
        };
        lock(&self.live_servers)
            .insert(conv_id.clone(), LiveServer { session_num, server: srv.clone(), proxy_url, proxy_token: proxy_tok });
        lock(&self.statuses).remove(&conv_id);
        let srv = pending.start();
        self.bind_pap_to_server(&srv).await;
        {
            let mut map = lock(&self.servers);
            let now = now_ms();
            let paired_at = map.get(&conv_id).map(|s| s.paired_at_ms).unwrap_or(now);
            map.insert(
                conv_id.clone(),
                SavedServer {
                    id: conv_id.clone(),
                    name: srv.server_name.clone(),
                    url: srv.server_url.clone(),
                    pairing_mode: srv.pairing_mode.clone(),
                    paired_at_ms: paired_at,
                    last_seen_ms: now,
                },
            );
            save_servers(&self.state_dir.join("servers.json"), &map);
        }
        let _ = self.update_settings(|s| {
            s.paused_hosts.remove(&conv_id);
        });
        self.emit(json!({
            "type": "session",
            "session": session_num,
            "role": "client",
            "remote": conv_id,
            "transport": srv.transport_path(),
            "pairing_mode": srv.pairing_mode,
        }));
        self.emit(json!({"type": "state"}));
        Ok(json!({
            "conversation": conv_id,
            "session": session_num,
            "server_name": srv.server_name,
            "transport": srv.transport_path(),
            "pairing_mode": srv.pairing_mode,
        }))
    }

    /// Admit an incoming DTLS 1.3 WebRTC SCTP visitor accepted via Auto Pair,
    /// Local Pair, Telegram Link, Cloud Pair, or Bluetooth Pair!
    async fn admit_incoming_sctp(self: &Arc<Self>, incoming: IncomingPairedSession) -> Result<(), ApiError> {
        let session_num = self.next_id.fetch_add(1, Ordering::Relaxed);
        let visitor_id = format!("sctp:{}", new_transfer_id());
        let sender_label = format!("Guest {session_num}");

        let cb_chat = Arc::downgrade(self);
        let cb_call = Arc::downgrade(self);
        let cb_rtt = Arc::downgrade(self);
        let cb_tx = Arc::downgrade(self);
        let cb_close = Arc::downgrade(self);

        let vid_chat = visitor_id.clone();
        let vid_call = visitor_id.clone();
        let vid_rtt = visitor_id.clone();
        let vid_tx = visitor_id.clone();
        let vid_close = visitor_id.clone();

        let callbacks = Arc::new(ServerCallbacks {
            on_chat: Box::new(move |_sender_name, text, payload| {
                if let Some(eng) = cb_chat.upgrade()
                    && payload["metadata"]["is_progress"] != true
                    && payload["metadata"]["is_streaming"] != true
                    && !text.trim().is_empty()
                {
                    let Some(display) = lock(&eng.live_host_sctp).get(&vid_chat).map(|v| v.sender_label.clone()) else { return };
                    let conv = if eng.space_enabled() { MY_SPACE.to_string() } else { vid_chat.clone() };
                    let mut msg = eng.message(&vid_chat, &display, false, &text);
                    agents::label_assistant(&mut msg, payload.get("metadata"));
                    eng.record(&conv, msg);
                    if conv != MY_SPACE {
                        eng.maybe_answer(session_num, &vid_chat, &text, &payload);
                    }
                    if conv == MY_SPACE {
                        drop(eng.relay(Some(&vid_chat), &text, &display));
                    }
                }
            }),
            on_call: Box::new(move |call| {
                if let Some(eng) = cb_call.upgrade() {
                    eng.on_call(session_num, SessionRole::Host, &vid_call, call);
                }
            }),
            on_rtt: Box::new(move |ms| {
                if let Some(eng) = cb_rtt.upgrade() {
                    eng.emit(json!({"type": "rtt", "session": session_num, "remote": vid_rtt, "rtt_ms": ms}));
                }
            }),
            on_transfer: Box::new(move |pub_json| {
                if let Some(eng) = cb_tx.upgrade() {
                    if pub_json.get("status").and_then(Value::as_str) == Some("completed")
                        && pub_json.get("direction").and_then(Value::as_str) == Some("download")
                        && let Some(tid) = pub_json.get("id").and_then(Value::as_str)
                        && let Some(item) = eng.transfers.get(tid)
                    {
                        let conv = if eng.space_enabled() { MY_SPACE.to_string() } else { vid_tx.clone() };
                        let msg = eng.attachment_message(&item);
                        eng.record(&conv, msg);
                    }
                    eng.emit(json!({"type": "transfer", "transfer": pub_json}));
                }
            }),
            on_closed: Box::new(move |reason| {
                if let Some(eng) = cb_close.upgrade() {
                    eng.library.disconnect(session_num);
                    lock(&eng.pending_calls).remove(&session_num);
                    {
                        let mut visitors = lock(&eng.live_host_sctp);
                        if visitors.get(&vid_close).is_none_or(|visitor| visitor.session_num != session_num) {
                            return;
                        }
                        visitors.remove(&vid_close);
                    }
                    eng.broadcast_presence();
                    eng.emit(json!({"type": "closed", "session": session_num, "remote": vid_close, "reason": reason}));
                    eng.emit(json!({"type": "state"}));
                }
            }),
            local_scopes: self.pairing_defaults(),
            on_http_request: Some(self.sctp_http_handler()),
            on_pap_event: None,
            on_peer_control: None,
        });

        let pending = PendingServerSession::from_established_channel(
            visitor_id.clone(),
            sender_label.clone(),
            String::new(),
            incoming.session_id,
            incoming.pairing_mode.clone(),
            incoming.peer,
            incoming.channel,
            self.transfers.clone(),
            callbacks,
        )
        .await?;
        let session = &pending.session;

        if let Some(mut welcome) = incoming.peer_welcome {
            if let Some(obj) = welcome.as_object_mut() {
                obj.insert("can_serve_browser".into(), json!(false));
                if let Some(caps) = obj.get_mut("capabilities").and_then(Value::as_array_mut) {
                    caps.retain(|v| v != "browser");
                }
                obj.insert("shared_apps".into(), json!([]));
                obj.insert("has_internet_proxy".into(), json!(false));
            }
            let _ = session.send_peer_control(welcome).await;
        }

        let transport = session.transport_path();
        lock(&self.live_host_sctp).insert(
            visitor_id.clone(),
            LiveHostSctp { session_num, sender_label, pairing_mode: incoming.pairing_mode.clone(), session: session.clone() },
        );
        pending.start();
        self.broadcast_presence();
        self.emit(json!({
            "type": "session",
            "session": session_num,
            "role": "host",
            "remote": visitor_id,
            "transport": transport,
            "pairing_mode": incoming.pairing_mode,
        }));
        self.emit(json!({"type": "state"}));
        Ok(())
    }

    pub async fn reconnect(self: &Arc<Self>, host: &str, credentials: &Credentials) -> Result<Value, ApiError> {
        if !self.settings().joins_outgoing() {
            return Err(ApiError::invalid(NEEDS_JOIN_ROLE));
        }
        if host.starts_with("server:") {
            let attempt = self.reserve(&mut lock(&self.joining), host)?;
            let saved = lock(&self.servers).get(host).cloned().ok_or_else(|| {
                ApiError::invalid("That device is no longer on your list. Connect to it again with a new invite.")
            })?;
            let pw = credentials.password.as_ref().map(|z| z.as_str()).unwrap_or_default();
            let code = credentials.totp.as_deref().unwrap_or_default();
            if code.is_empty() {
                // Only a server joined with an invite or its web address can take a code here.
                let paired = ["telegram_link", "local_pair", "auto_pair", "cloud_pair", "bluetooth_pair", "peer_link"];
                let message = if saved.url.starts_with("http") && !paired.contains(&saved.pairing_mode.as_str()) {
                    "Enter a new pairing code from your AutoYou server, or the 6-digit code from the authenticator app."
                } else {
                    "Connect to this device again from Ways to connect."
                };
                return Err(ApiError::new("code_required", message));
            }
            return self.connect_server(&saved.url, pw, code, Some(&attempt)).await;
        }
        let attempt = {
            let mut pending = lock(&self.joining);
            if self.joined(host) {
                return Ok(json!({"conversation": host, "already": true}));
            }
            self.reserve(&mut pending, host)?
        };
        attempt.run(self.node.reconnect(host, credentials), true).await
    }

    fn mark_failure(&self, host: &str, error: &ApiError) {
        let mut statuses = lock(&self.statuses);
        let attempt = statuses.get(host).map(|s| s.attempt.saturating_add(1)).unwrap_or(1);
        let status = match error.code {
            "rate_limited" if statuses.get(host).is_some_and(|s| s.status == "needs_password") => "needs_password",
            "needs_invite" | "expired" | "denied" | "invalid" => "needs_invite",
            "password_required" | "code_required" => "needs_password",
            _ => "offline",
        };
        let backoff = Duration::from_secs((2u64 << attempt.min(5)).min(60));
        statuses.insert(
            host.to_string(),
            HostStatus { status, attempt, next_at: Instant::now() + backoff, error: Some(error.message.clone()) },
        );
        drop(statuses);
        self.emit(json!({"type": "state"}));
    }

    /// Old readers can finish after a replacement session has been installed.
    fn remove_server_session(&self, id: &str, session_num: u64) -> bool {
        let mut servers = lock(&self.live_servers);
        if servers.get(id).is_none_or(|server| server.session_num != session_num) {
            return false;
        }
        servers.remove(id);
        true
    }

    /// Disconnect from a joined host and stop reconnecting until asked.
    pub fn pause(&self, host: &str) -> Result<(), ApiError> {
        self.pause_locked(host, &mut lock(&self.joining))
    }

    fn pause_locked(&self, host: &str, pending: &mut recovery::Pending) -> Result<(), ApiError> {
        if let Some(stop) = pending.remove(host) {
            stop.notify_one();
        }
        self.update_settings(|s| {
            s.paused_hosts.insert(host.to_string());
        })?;
        if host.starts_with("server:") {
            if let Some(live) = lock(&self.live_servers).remove(host) {
                live.server.close("disconnected by the user");
            }
            self.pap_connection_closed(host);
            lock(&self.statuses)
                .insert(host.to_string(), HostStatus { status: "paused", attempt: 0, next_at: Instant::now(), error: None });
            self.emit(json!({"type": "state"}));
            return Ok(());
        }
        let ids: Vec<u64> = lock(&self.sessions)
            .iter()
            .filter(|(_, live)| live.remote == host && live.role == SessionRole::Client)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(live) = lock(&self.sessions).remove(&id) {
                live.peer.close("disconnected by the user");
            }
        }
        lock(&self.presence).remove(host);
        lock(&self.statuses)
            .insert(host.to_string(), HostStatus { status: "paused", attempt: 0, next_at: Instant::now(), error: None });
        self.emit(json!({"type": "state"}));
        Ok(())
    }

    /// Leave a host entirely: disconnect and forget the pairing.
    pub fn leave(&self, host: &str) -> Result<(), ApiError> {
        let mut pending = lock(&self.joining);
        self.library.remove_access(Some(host))?;
        self.pause_locked(host, &mut pending)?;
        if host.starts_with("server:") {
            let mut map = lock(&self.servers);
            map.remove(host);
            save_servers(&self.state_dir.join("servers.json"), &map);
        } else {
            self.node.client().forget(host)?;
        }
        let _ = self.update_settings(|s| {
            s.paused_hosts.remove(host);
        });
        lock(&self.statuses).remove(host);
        lock(&self.conversations).remove(host);
        self.emit(json!({"type": "state"}));
        Ok(())
    }

    pub fn close_visitor(&self, peer: &str) {
        let removed = lock(&self.live_host_sctp).remove(peer);
        if let Some(sctp) = removed {
            sctp.session.close("closed by the host");
            self.broadcast_presence();
            self.emit(json!({"type": "state"}));
            return;
        }
        let ids: Vec<u64> = lock(&self.sessions)
            .iter()
            .filter(|(_, live)| live.remote == peer && live.role == SessionRole::Host)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            if let Some(live) = lock(&self.sessions).remove(&id) {
                live.peer.close("closed by the host");
            }
        }
        self.broadcast_presence();
    }

    pub fn set_space(&self, enabled: bool) -> Result<(), ApiError> {
        self.node.host().set_space(enabled)?;
        self.broadcast_presence();
        self.emit(json!({"type": "state"}));
        Ok(())
    }

    /// Everything the UI shows.
    pub fn state(&self) -> Value {
        let node = &self.node;
        let host = node.host().snapshot();
        let members = if host.space { self.my_members() } else { Vec::new() };
        // Take this snapshot first. Installing a connection takes the pending
        // lock before the session and status locks.
        let joining: HashSet<_> = lock(&self.joining).keys().cloned().collect();
        let sessions = lock(&self.sessions);
        let live_for = |remote: &str, role: SessionRole| {
            sessions.iter().rev().find(|(_, live)| live.remote == remote && live.role == role).map(|(id, live)| (*id, live))
        };
        let mut devices: Vec<Value> = node
            .host()
            .peers()
            .into_iter()
            .map(|(id, record)| {
                let online = live_for(&id, SessionRole::Host).is_some();
                json!({
                    "id": id, "short_id": short_id(&id),
                    "name": record.name,
                    "permissions": record.grant.scopes, "paired_at_ms": record.paired_at_ms,
                    "last_seen_ms": record.last_seen_ms, "online": online,
                })
            })
            .collect();
        let statuses = lock(&self.statuses);
        let presence = lock(&self.presence);
        let settings = self.settings();
        let paused = settings.paused_hosts.clone();
        let mut forwards_list = Vec::new();
        let mut spaces: Vec<Value> = node
            .client()
            .hosts()
            .into_iter()
            .map(|(id, known)| {
                let live = live_for(&id, SessionRole::Client);
                if let Some((_, l)) = live {
                    for f in &l.forwards {
                        forwards_list.push(json!({
                            "conversation": id,
                            "host_name": known.name,
                            "service": f.service,
                            "url": f.url(),
                            "port": f.local_addr.port(),
                            "kind": "stream",
                        }));
                    }
                }
                let status = if live.is_some() {
                    "online"
                } else if joining.contains(&id) {
                    "connecting"
                } else if !settings.joins_outgoing() {
                    "paused"
                } else {
                    match statuses.get(&id).map(|s| s.status) {
                        Some(reason @ ("needs_password" | "needs_invite")) => reason,
                        _ if paused.contains(&id) => "paused",
                        status => status.unwrap_or("connecting"),
                    }
                };
                json!({
                    "id": id, "short_id": short_id(&id), "name": known.name,
                    "server": false,
                    "is_autoyou_server": false,
                    "apps": known.services, "status": status,
                    "error": statuses.get(&id).and_then(|s| s.error.clone()),
                    "session": live.map(|(sid, _)| sid),
                    "transport": live.map(|(_, l)| l.peer.transport()),
                    "rtt_ms": live.and_then(|(_, l)| l.peer.rtt_ms()),
                    "members": presence.get(&id).cloned().unwrap_or_default(),
                    "space": !presence.get(&id).map(Vec::is_empty).unwrap_or(true),
                    "paired_at_ms": known.paired_at_ms,
                })
            })
            .collect();

        // Append full AutoYou-Server and Peer Link SCTP connections!
        let live_srvs = lock(&self.live_servers);
        for (id, saved) in lock(&self.servers).iter() {
            let live = live_srvs.get(id).filter(|live| !live.server.is_closed());
            let pairing_mode = live.map(|l| l.server.pairing_mode.as_str()).unwrap_or(saved.pairing_mode.as_str());
            let is_peer_link = pairing_mode == "peer_link";
            let can_browse = !is_peer_link || live.is_some_and(|l| l.server.remote_can_browse());
            if can_browse
                && let Some(ls) = live
                && let Some(url) = &ls.proxy_url
            {
                forwards_list.push(json!({
                    "conversation": id,
                    "host_name": saved.name,
                    "service": "web-workspace",
                    "url": url,
                    "token": ls.proxy_token,
                    "kind": "sctp-proxy",
                }));
            }
            let status = if live.is_some() {
                "online"
            } else if joining.contains(id) {
                "connecting"
            } else if paused.contains(id) {
                "paused"
            } else {
                statuses.get(id).map(|s| s.status).unwrap_or("needs_invite")
            };
            spaces.push(json!({
                "id": id,
                "short_id": short_id(id.trim_start_matches("server:")),
                "name": saved.name,
                "server": can_browse,
                "is_autoyou_server": !is_peer_link,
                "server_url": saved.url,
                "apps": if can_browse { json!(["web-workspace"]) } else { json!([]) },
                "status": status,
                "error": statuses.get(id).and_then(|s| s.error.clone()),
                "session": live.map(|l| l.session_num),
                "transport": live.map(|l| l.server.transport_path()),
                "pairing_mode": pairing_mode,
                "proxy_url": if can_browse { live.and_then(|l| l.proxy_url.clone()) } else { None },
                "proxy_token": if can_browse { live.and_then(|l| l.proxy_token.clone()) } else { None },
                "rtt_ms": live.and_then(|l| l.server.rtt_ms()),
                "members": [],
                "space": false,
                "paired_at_ms": saved.paired_at_ms,
            }));
        }
        drop(live_srvs);

        // A reconnect can overlap the previous link. Expose the same newest
        // session as session_for so the first row never invites a stale one.
        let mut shown = HashSet::new();
        let mut visitors: Vec<Value> = sessions
            .iter()
            .rev()
            .filter(|(_, live)| live.role == SessionRole::Host && shown.insert(live.remote.as_str()))
            .map(|(id, live)| {
                json!({
                    "session": id, "id": live.remote, "short_id": short_id(&live.remote),
                    "name": self.peer_name(&live.remote), "transport": live.peer.transport(), "rtt_ms": live.peer.rtt_ms(),
                })
            })
            .collect();
        drop(shown);
        drop(sessions);
        for (id, sctp) in lock(&self.live_host_sctp).iter() {
            if sctp.session.is_closed() {
                continue;
            }
            visitors.push(json!({
                "session": sctp.session_num,
                "id": id,
                "short_id": short_id(id.trim_start_matches("sctp:")),
                "name": sctp.sender_label,
                "transport": sctp.session.transport_path(),
                "pairing_mode": sctp.pairing_mode,
                "rtt_ms": sctp.session.rtt_ms(),
            }));
        }
        for (id, visitor) in lock(&self.live_host_sctp).iter() {
            devices.push(json!({"id":id,"short_id":visitor.pairing_mode,"name":visitor.sender_label,"online":true,
                "pairing_session":visitor.session_num,"permissions":visitor.session.permissions()}));
        }
        for (id, live) in lock(&self.live_servers).iter() {
            if live.server.pairing_mode == "peer_link" {
                devices.push(json!({"id":id,"short_id":"Peer Link","name":live.server.server_name,"online":true,
                    "pairing_session":live.session_num,"permissions":live.server.permissions()}));
            }
        }
        let apps: Vec<Value> = node
            .services()
            .list()
            .into_iter()
            .map(|s| json!({"name": s.name, "target": s.target, "kind": s.kind, "lan": s.allow_private}))
            .collect();
        let pending: Value = lock(&self.pending_calls).iter().map(|(id, events)| (id.to_string(), json!(events))).collect();
        let active_transfers: Vec<Value> = self
            .transfers
            .list(None)
            .into_iter()
            .filter(|t| matches!(t["status"].as_str(), Some("sending" | "receiving")))
            .collect();
        json!({
            "me": {"id": node.endpoint_id(), "short_id": short_id(&node.endpoint_id()), "name": host.name},
            "onboarded": settings.onboarded,
            "bluetooth_available": cfg!(not(target_os = "android")),
            "role": settings.role,
            "sharing": {
                "mode": host.security, "autoyou_mode": host.security.autoyou_name(),
                "password_set": host.password.is_some(), "code_set": host.totp.is_some(),
                "code_verified": host.totp.as_ref().is_some_and(|r| r.last_step.is_some()),
                "every_session": host.password_every_session, "space": host.space,
                "permissions": host.scopes,
                "accepting": settings.accepts_incoming(),
            },
            "apps": apps,
            "forwards": forwards_list,
            "devices": devices,
            "spaces": spaces,
            "visitors": visitors,
            "active_transfers": active_transfers,
            "my_space": {"enabled": host.space, "members": members},
            "settings": {
                "role": settings.role,
                "network": settings.network, "network_label": settings.network_label(),
                "ice_servers": settings.ice_servers,
                "managed_calls": crate::call_settings::managed(),
                "custom_calls": !crate::call_settings::managed() && crate::call_settings::imported(self),
                "local_calls": self.pairing.loopback_only,
                "calls_in_browser": self.platform.calls_in_browser,
                "shell": self.platform.shell, "os": self.platform.os,
            },
            "pending_calls": pending,
            "local_requests":self.pairing.local_requests(),
            "pap": self.pap.summary(),
            "personal_agents": self.library.stats(),
        })
    }
    pub fn shared_app_names(&self) -> Vec<String> {
        self.node.services().list().into_iter().filter(|s| s.kind != ServiceKind::Proxy).map(|s| s.name).collect()
    }

    pub fn has_internet_proxy(&self) -> bool {
        self.node.services().list().into_iter().any(|s| s.kind == ServiceKind::Proxy)
    }

    /// Broadcast updated Sharing-tab web server list to all connected Peer Link sessions
    /// (both incoming hosts and outgoing guests) so mobile peers enable Shared Web Apps immediately.
    fn pairing_defaults(&self) -> Vec<String> {
        self.node.host().snapshot().scopes.into_iter().filter(|s| matches!(s.as_str(), "chat" | "files" | "media")).collect()
    }

    pub(crate) fn set_pairing_permissions(&self, id: &str, num: u64, mut scopes: Vec<String>) -> Result<(), ApiError> {
        let srv = self
            .server_by_session_num(num)
            .filter(|s| s.id == id && !s.is_closed() && (id.starts_with("sctp:") || s.pairing_mode == "peer_link"))
            .ok_or_else(|| ApiError::invalid("This connection ended."))?;
        scopes.retain(|s| matches!(s.as_str(), "chat" | "files" | "media" | "browser" | "proxy"));
        srv.set_permissions(scopes);
        self.notify_peer_shared_apps();
        Ok(())
    }

    pub fn notify_peer_shared_apps(&self) {
        let payload = json!({
            "event": "peer_shared_apps",
            "can_serve_browser": true,
            "shared_apps": self.shared_app_names(),
            "has_internet_proxy": self.has_internet_proxy(),
            "host_name": self.my_name(),
        });
        let mut targets: Vec<Arc<ServerSession>> = Vec::new();
        for ls in lock(&self.live_servers).values() {
            if ls.server.pairing_mode == "peer_link" {
                targets.push(ls.server.clone());
            }
        }
        for hs in lock(&self.live_host_sctp).values() {
            if hs.pairing_mode == "peer_link" {
                targets.push(hs.session.clone());
            }
        }
        for srv in targets {
            let mut msg = payload.clone();
            if !srv.permits("browser") || !self.settings().accepts_incoming() {
                msg["can_serve_browser"] = json!(false);
                msg["shared_apps"] = json!([]);
                msg["has_internet_proxy"] = json!(false);
            } else if !srv.permits("proxy") {
                msg["has_internet_proxy"] = json!(false);
            }
            tokio::spawn(async move {
                let _ = srv.send_peer_control(msg).await;
            });
        }
        self.emit(json!({"type": "state"}));
    }

    /// Lazily start (or hide) the local browser proxy for a Peer Link session when
    /// `peer_welcome` / `peer_mode` / `peer_shared_apps` updates `remote_can_browse`.
    async fn sync_peer_link_proxy(&self, conv_id: &str) {
        let srv = lock(&self.live_servers).get(conv_id).map(|l| l.server.clone());
        let Some(srv) = srv else { return };
        if srv.remote_can_browse() {
            let already = lock(&self.live_servers).get(conv_id).is_some_and(|l| l.proxy_url.is_some());
            if !already
                && let Ok((url, tok)) = srv.ensure_web_proxy(&self.own_ports).await
                && let Some(entry) = lock(&self.live_servers).get_mut(conv_id)
            {
                entry.proxy_url = Some(url);
                entry.proxy_token = Some(tok);
            }
        } else if let Some(entry) = lock(&self.live_servers).get_mut(conv_id) {
            entry.proxy_url = None;
            entry.proxy_token = None;
        }
        self.emit(json!({"type": "state"}));
    }

    fn sctp_http_handler(self: &Arc<Self>) -> AsyncHttpRequestHandler {
        let weak = Arc::downgrade(self);
        Box::new(move |session, req_id, payload| {
            let weak = weak.clone();
            Box::pin(async move {
                let Some(eng) = weak.upgrade() else { return };
                let (status, headers, body) = eng.resolve_sctp_http_request(&session, &payload).await;
                match body {
                    WebBody::Page(data) => {
                        let _ = session.send_http_reply(&req_id, status, headers, data).await;
                    }
                    WebBody::Stream(stream) => {
                        let _ = session.send_http_stream(&req_id, status, headers, *stream).await;
                    }
                }
            })
        })
    }

    async fn resolve_sctp_http_request(&self, session: &ServerSession, payload: &Value) -> WebReply {
        if !self.settings().accepts_incoming() || !session.permits("browser") {
            return text_page(403, "Web apps are disabled for this device.");
        }
        let services = self.node.services();
        let all_specs = services.list();
        let shared_apps: Vec<ServiceSpec> = all_specs.iter().filter(|s| s.kind != ServiceKind::Proxy).cloned().collect();
        let proxy_spec = all_specs.iter().find(|s| s.kind == ServiceKind::Proxy).cloned();
        let host_name = self.my_name();
        let method = payload.get("method").and_then(Value::as_str).unwrap_or("GET");
        let raw_url = payload.get("url").and_then(Value::as_str).unwrap_or("/");
        let req_headers = extract_sctp_req_headers(payload);
        let Ok(req_body) = crate::server_client::decode_body(payload, 32 * 1024 * 1024) else {
            return text_page(413, "Invalid or oversized request.");
        };

        // External absolute URL (e.g. `https://example.com/...` from mobile browser):
        // forward only if Internet sharing is enabled in Sharing, respecting `allow_private`.
        if let Some((is_https, host, port, path_and_query)) = parse_external_http_url(raw_url) {
            if !is_loopback_target(&host) {
                let Some(proxy) = proxy_spec.filter(|_| session.permits("proxy")) else {
                    return text_page(403, INTERNET_NOT_SHARED);
                };
                return proxy_external_http(
                    is_https,
                    &host,
                    port,
                    &path_and_query,
                    method,
                    &req_headers,
                    req_body,
                    proxy.allow_private,
                )
                .await;
            }
            // Loopback absolute URL: treat its path as a local request against shared apps.
            return self.resolve_local_sctp_path(&host_name, &shared_apps, method, &path_and_query, &req_headers, req_body).await;
        }

        let path_and_query = if raw_url.starts_with('/') { raw_url.to_string() } else { format!("/{raw_url}") };
        self.resolve_local_sctp_path(&host_name, &shared_apps, method, &path_and_query, &req_headers, req_body).await
    }

    async fn resolve_local_sctp_path(
        &self,
        host_name: &str,
        shared_apps: &[ServiceSpec],
        method: &str,
        path_and_query: &str,
        req_headers: &[(String, String)],
        req_body: Vec<u8>,
    ) -> WebReply {
        let (path_only, query) = match path_and_query.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (path_and_query, None),
        };
        let app_names: Vec<String> = shared_apps.iter().map(|s| s.name.clone()).collect();

        // 1. Mobile & Chrome Website Apps directory JSON endpoint.
        if matches!(path_only, "/api/websites" | "/api/agent-websites" | "/api/agent-frontends") {
            let frontends: Vec<Value> = shared_apps
                .iter()
                .map(|s| {
                    let launch = format!("/agent/{}/", s.name);
                    json!({
                        "agent_name": s.name,
                        "display_name": s.name,
                        "name": s.name,
                        "title": s.name,
                        "description": format!("Shared from {host_name}"),
                        "launch_path": launch,
                        "proxy_path": launch,
                        "url": launch,
                        "route_mode": "proxy",
                        "status": "running",
                        "running": true,
                    })
                })
                .collect();
            let body = json!({ "success": true, "frontends": frontends }).to_string().into_bytes();
            return (
                200,
                vec![("content-type".into(), "application/json".into()), ("cache-control".into(), "no-store".into())],
                WebBody::Page(body),
            );
        }

        // 2. Shared apps directory HTML page (or JSON status for non-HTML clients).
        if matches!(path_only, "/" | "/websites" | "/agent-websites" | "/agent-frontends") {
            let wants_page = req_headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("accept") && v.contains("text/html"));
            if wants_page || path_only != "/" {
                let html = visitor_page(host_name, &app_names);
                return (
                    200,
                    vec![("content-type".into(), "text/html; charset=utf-8".into()), ("cache-control".into(), "no-store".into())],
                    WebBody::Page(html.into_bytes()),
                );
            }
            let status = json!({
                "ok": true,
                "host": host_name,
                "product": "AutoYou Connect",
                "path": path_and_query,
                "shared_apps": app_names,
            });
            return (
                200,
                vec![("content-type".into(), "application/json".into())],
                WebBody::Page(status.to_string().into_bytes()),
            );
        }

        // 3. Explicit shared app prefix: `/agent/<name>/...` or `/shared/<name>/...`.
        if let Some((prefix, service_name, sub_path)) = split_shared_app_path(path_only) {
            if let Some(spec) = shared_apps.iter().find(|s| s.name == service_name) {
                if sub_path.is_none() {
                    let mut loc = format!("/{prefix}/{service_name}/");
                    if let Some(q) = query {
                        loc.push('?');
                        loc.push_str(q);
                    }
                    return (307, vec![("location".into(), loc)], WebBody::Page(Vec::new()));
                }
                let mut upstream_uri = sub_path.unwrap_or("/").to_string();
                if let Some(q) = query {
                    upstream_uri.push('?');
                    upstream_uri.push_str(q);
                }
                let mount = format!("/{prefix}/{service_name}");
                return proxy_to_shared_service(spec, &mount, method, &upstream_uri, req_headers, req_body).await;
            }
            return text_page(404, format!("{host_name} isn't sharing an app called \"{service_name}\" right now."));
        }

        // 4. Root-relative SPA asset / API fallback via Referer, Cookie, or single shared app.
        let inferred = infer_service_from_referer(req_headers)
            .or_else(|| infer_service_from_cookie(req_headers))
            .and_then(|name| shared_apps.iter().find(|s| s.name == name))
            .or_else(|| (shared_apps.len() == 1).then(|| &shared_apps[0]));

        if let Some(spec) = inferred {
            let mount = format!("/agent/{}", spec.name);
            return proxy_to_shared_service(spec, &mount, method, path_and_query, req_headers, req_body).await;
        }

        (
            404,
            vec![("content-type".into(), "text/html; charset=utf-8".into())],
            WebBody::Page(visitor_page(host_name, &app_names).into_bytes()),
        )
    }
}

fn role_name(role: SessionRole) -> &'static str {
    if role == SessionRole::Host { "host" } else { "client" }
}

const INTERNET_NOT_SHARED: &str = "The other device isn't sharing its internet connection. Its owner can turn on \"Let devices browse \
                                   through this computer\" under Sharing in AutoYou Connect.";
const LOCAL_NETWORK_NOT_SHARED: &str = "The other device shares its internet connection, but not its own network. Its owner can turn on \
                                        \"Include this computer and its local network\" under Sharing in AutoYou Connect.";

/// A short message shown in the visitor's browser instead of the page it asked for.
fn text_page(status: u16, text: impl Into<String>) -> WebReply {
    (status, vec![("content-type".into(), "text/plain; charset=utf-8".into())], WebBody::Page(text.into().into_bytes()))
}

const CHECK_APP: &str = "Check that it is running on the other device, then reload this page.";
const CHECK_WEBSITE: &str = "Check the address, or try again in a few minutes.";

/// Why a page didn't open, in plain words. The technical reason goes to the log. `name` is the app or the website.
fn page_failed(name: &str, advice: &str, technical: &str) -> WebReply {
    tracing::debug!(name, error = technical, "page request failed");
    if technical.contains("length limit exceeded") {
        text_page(502, format!("That page or file from {name} is too big to open this way."))
    } else {
        let status = if technical.contains("timed out") { 504 } else { 502 };
        text_page(status, format!("{name} isn't answering. {advice}"))
    }
}

/// The page a visitor sees when it opens this device in a browser, listing clickable links
/// to every app currently shared under Sharing.
fn visitor_page(host_name: &str, apps: &[String]) -> String {
    let safe = |text: &str| text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let name = safe(host_name);
    let shared = if apps.is_empty() {
        String::new()
    } else {
        let mut links = String::new();
        for app in apps {
            let esc = safe(app);
            links.push_str(&format!(
                "<li style=\"margin:0.5rem 0\"><a href=\"/agent/{esc}/\" \
                 style=\"display:block;padding:0.75rem 1rem;border-radius:10px;border:1px solid #334155;\
                 text-decoration:none;color:inherit;font-weight:600\">{esc} &rarr;</a></li>"
            ));
        }
        format!("<p>It shares: {}.</p><ul style=\"list-style:none;padding:0;margin:1rem 0\">{links}</ul>", safe(&apps.join(", ")))
    };
    let intro = if apps.is_empty() {
        "It isn't sharing any apps yet. To share one, open AutoYou Connect on that device and choose Sharing."
    } else {
        "Choose an app to open it here."
    };
    format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <title>{name}</title><body style=\"font:16px/1.5 system-ui,sans-serif;max-width:34rem;margin:10vh auto;padding:0 1rem\">\
         <h1>{name} is connected</h1><p>{intro}</p>{shared}</body></html>"
    )
}

fn extract_sctp_req_headers(payload: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(map) = payload.get("headers").and_then(Value::as_object) {
        for (k, v) in map {
            if let Some(s) = v.as_str() {
                out.push((k.clone(), s.to_string()));
            }
        }
    }
    out
}

fn split_shared_app_path(path: &str) -> Option<(&'static str, String, Option<&str>)> {
    for prefix in ["agent", "shared"] {
        let marker = format!("/{prefix}/");
        if let Some(rest) = path.strip_prefix(&marker) {
            if rest.is_empty() {
                return None;
            }
            return match rest.find('/') {
                Some(idx) => {
                    let name = &rest[..idx];
                    if name.is_empty() { None } else { Some((prefix, name.to_string(), Some(&rest[idx..]))) }
                }
                None => Some((prefix, rest.to_string(), None)),
            };
        }
    }
    None
}

fn infer_service_from_referer(headers: &[(String, String)]) -> Option<String> {
    let referer = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("referer")).map(|(_, v)| v.as_str())?;
    let path = match referer.split_once("://") {
        Some((_, after)) => after.find('/').map(|i| &after[i..]).unwrap_or("/"),
        None => referer,
    };
    let path_only = path.split_once('?').map(|(p, _)| p).unwrap_or(path);
    split_shared_app_path(path_only).map(|(_, name, _)| name)
}

fn infer_service_from_cookie(headers: &[(String, String)]) -> Option<String> {
    for (k, v) in headers {
        if !k.eq_ignore_ascii_case("cookie") {
            continue;
        }
        for part in v.split(';') {
            if let Some(val) = part.trim().strip_prefix("__ayc_service=") {
                let clean = val.trim();
                if !clean.is_empty() && clean.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                    return Some(clean.to_string());
                }
            }
        }
    }
    None
}

fn parse_external_http_url(raw: &str) -> Option<(bool, String, u16, String)> {
    let (is_https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else {
        let r = raw.strip_prefix("http://")?;
        (false, r)
    };
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let authority = authority.split('@').next_back().unwrap_or(authority);
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let (h, after) = r.split_once(']')?;
        let p = after.strip_prefix(':').and_then(|s| s.parse::<u16>().ok()).unwrap_or(default_port);
        (h.to_string(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().ok()?)
    } else {
        (authority.to_string(), default_port)
    };
    if host.is_empty() {
        return None;
    }
    Some((is_https, host, port, path_and_query))
}

fn is_loopback_target(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

type WebReply = (u16, Vec<(String, String)>, WebBody);
enum WebBody {
    Page(Vec<u8>),
    Stream(Box<hyper::body::Incoming>),
}

async fn proxy_to_shared_service(
    spec: &ServiceSpec,
    mount_prefix: &str,
    method: &str,
    upstream_uri: &str,
    req_headers: &[(String, String)],
    req_body: Vec<u8>,
) -> WebReply {
    let host_header = spec.server_name.clone().unwrap_or_else(|| spec.address.clone());
    let tcp = match tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(&spec.address)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return page_failed(&spec.name, CHECK_APP, &format!("connect failed: {e}")),
        Err(_) => return page_failed(&spec.name, CHECK_APP, "connect timed out"),
    };
    let _ = tcp.set_nodelay(true);
    let is_tls = spec.kind == ServiceKind::Tls;
    let tls_name = spec.server_name.clone().unwrap_or_else(|| "localhost".into());
    let result = send_http1_over_stream(tcp, is_tls, &tls_name, &host_header, method, upstream_uri, req_headers, req_body).await;
    match result {
        Ok((status, mut headers, body)) => {
            let mut is_html = false;
            for (k, v) in &mut headers {
                if k.eq_ignore_ascii_case("content-type") && v.to_ascii_lowercase().contains("text/html") {
                    is_html = true;
                }
                if k.eq_ignore_ascii_case("location")
                    && v.starts_with('/')
                    && !v.starts_with("//")
                    && !v.starts_with(mount_prefix)
                {
                    *v = format!("{mount_prefix}{v}");
                }
            }
            if is_html {
                headers.push(("set-cookie".into(), format!("__ayc_service={}; Path=/; SameSite=Lax", spec.name)));
            }
            (status, headers, body)
        }
        Err(msg) => page_failed(&spec.name, CHECK_APP, &msg),
    }
}

#[allow(clippy::too_many_arguments)]
async fn proxy_external_http(
    is_https: bool,
    host: &str,
    port: u16,
    path_and_query: &str,
    method: &str,
    req_headers: &[(String, String)],
    req_body: Vec<u8>,
    allow_private: bool,
) -> WebReply {
    let addrs: Vec<std::net::SocketAddr> = match tokio::net::lookup_host((host, port)).await {
        Ok(iter) => iter.collect(),
        Err(_) => return text_page(502, format!("Couldn't find {host}. Check the address, then try again.")),
    };
    let Some(target) = addrs.into_iter().find(|a| allow_private || autoyou_connect::http::proxy::is_public(a.ip())) else {
        return text_page(403, LOCAL_NETWORK_NOT_SHARED);
    };
    let tcp = match tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(target)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return page_failed(host, CHECK_WEBSITE, &format!("connect failed: {e}")),
        Err(_) => return page_failed(host, CHECK_WEBSITE, "connect timed out"),
    };
    let _ = tcp.set_nodelay(true);
    let default_port = if is_https { 443 } else { 80 };
    let host_header = if port == default_port { host.to_string() } else { format!("{host}:{port}") };
    match send_http1_over_stream(tcp, is_https, host, &host_header, method, path_and_query, req_headers, req_body).await {
        Ok(ok) => ok,
        Err(msg) => page_failed(host, CHECK_WEBSITE, &msg),
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_http1_over_stream(
    tcp: tokio::net::TcpStream,
    is_tls: bool,
    tls_name: &str,
    host_header: &str,
    method: &str,
    uri: &str,
    req_headers: &[(String, String)],
    req_body: Vec<u8>,
) -> Result<WebReply, String> {
    let mut builder = http::Request::builder().method(method).uri(uri);
    for (k, v) in req_headers {
        let lower = k.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "connection" | "content-length" | "transfer-encoding" | "upgrade" | "keep-alive" | "accept-encoding"
        ) {
            continue;
        }
        builder = builder.header(k.as_str(), v.as_str());
    }
    builder = builder
        .header(http::header::HOST, host_header)
        .header(http::header::CONNECTION, "close")
        .header(http::header::ACCEPT_ENCODING, "identity");
    let request = builder.body(Full::new(Bytes::from(req_body))).map_err(|e| format!("Invalid request: {e}"))?;

    let response = if is_tls {
        let tls_stream = autoyou_connect::http::tls::connect(tcp, tls_name)
            .await
            .map_err(|e| format!("TLS handshake with {tls_name} failed: {e}"))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| format!("HTTP handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(900), sender.send_request(request))
            .await
            .map_err(|_| "Upstream timed out.".to_string())?
            .map_err(|e| format!("Upstream request failed: {e}"))?
    } else {
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.map_err(|e| format!("HTTP handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        tokio::time::timeout(Duration::from_secs(900), sender.send_request(request))
            .await
            .map_err(|_| "Upstream timed out.".to_string())?
            .map_err(|e| format!("Upstream request failed: {e}"))?
    };

    let status = response.status().as_u16();
    let mut headers = Vec::new();
    for (k, v) in response.headers() {
        if matches!(k.as_str(), "transfer-encoding" | "connection" | "keep-alive") {
            continue;
        }
        headers.push((k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()));
    }
    Ok((status, headers, WebBody::Stream(Box::new(response.into_body()))))
}

fn load_servers(path: &Path) -> BTreeMap<String, SavedServer> {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

fn save_servers(path: &Path, map: &BTreeMap<String, SavedServer>) {
    if let Ok(bytes) = serde_json::to_vec_pretty(map) {
        let _ = autoyou_connect::auth::store::write_atomic(path, &bytes);
    }
}

/// A short, human-checkable form of an endpoint id.
pub fn short_id(id: &str) -> String {
    let id: String = id.chars().filter(|c| c.is_ascii_alphanumeric()).take(8).collect();
    if id.len() == 8 { format!("{}-{}", &id[..4], &id[4..]) } else { id }
}

#[cfg(test)]
mod tests {
    use super::{CHECK_APP, INTERNET_NOT_SHARED, LOCAL_NETWORK_NOT_SHARED, page_failed, visitor_page};

    #[tokio::test]
    async fn chat_queued_before_admission_reaches_the_registered_visitor_in_order() {
        use autoyou_connect::{IrohConfig, NetworkMode};
        use autoyou_connect_webrtc::{DataChannelSpec, RtcPeer, RtcPeerConfig};
        use serde_json::json;
        use std::{path::PathBuf, time::Duration};

        let root = std::env::var_os("AUTOYOU_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("ayc-admit-{}", super::new_transfer_id()));
        let network = IrohConfig { mode: NetworkMode::Loopback, ..IrohConfig::default() };
        let platform = super::Platform { shell: "test", calls_in_browser: false, os: "test" };
        let host = crate::start(Some(root.clone()), Some(network), platform, true).await.unwrap();
        let cfg = RtcPeerConfig::loopback();
        let (client, offer) = RtcPeer::create_offer(&cfg, &[DataChannelSpec::reliable("chat")]).await.unwrap();
        let (peer, answer) = RtcPeer::accept_offer(&cfg, &offer).await.unwrap();
        client.accept_answer(&answer).await.unwrap();
        let chat = client.channel_by_label("chat").await.unwrap();
        chat.wait_open().await.unwrap();
        let channel = peer.next_incoming_channel().await.unwrap();
        let frame = |text| json!({"header":{"message_type":"chat"}, "payload":{"message":text}}).to_string();
        // The client sees the channel open before the host has admitted the visitor.
        chat.send_text(&frame("first")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        host.admit_incoming_sctp(super::IncomingPairedSession {
            session_id: "synthetic-session".into(),
            sender_key: "synthetic-client".into(),
            pairing_mode: "local_pair".into(),
            peer: peer.into(),
            channel,
            peer_welcome: None,
        })
        .await
        .unwrap();
        let visitor = super::lock(&host.live_host_sctp).keys().next().unwrap().clone();
        chat.send_text(&frame("second")).await.unwrap();
        let messages = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let messages = host.messages(&visitor);
                if messages.as_array().unwrap().iter().any(|m| m["text"] == "second") {
                    break messages;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        client.close();
        host.node.shutdown().await;
        let _ = std::fs::remove_dir_all(root);
        assert_eq!(messages.as_array().unwrap().len(), 2);
        assert_eq!(messages[0]["text"], "first");
        assert_eq!(messages[1]["text"], "second");
    }

    #[test]
    fn delayed_agent_lists_cannot_undo_a_grant_or_restore_withdrawn_offers() {
        let mut order = super::OfferOrder::default();
        let update = |n: u64| serde_json::json!(n);
        assert!(order.accept(None)); // older clients
        assert!(order.accept(None));
        assert!(order.accept(Some(&update(2)))); // ticket redeemed
        assert!(!order.accept(Some(&update(1)))); // initial empty list
        assert!(!order.accept(None));
        assert!(order.accept(Some(&update(3)))); // offer withdrawn
        assert!(!order.accept(Some(&update(2))));
        assert!(!order.accept(Some(&update(3))));
        assert!(!order.accept(Some(&serde_json::Value::Null)));
        assert!(super::OfferOrder::default().accept(Some(&update(1))));
    }

    #[test]
    fn a_visitor_page_is_readable_and_escapes_names() {
        let page = visitor_page("<b>Studio</b>", &["photos".into(), "a&b".into()]);
        assert!(page.contains("&lt;b&gt;Studio&lt;/b&gt; is connected") && page.contains("It shares: photos, a&amp;b."));
        assert!(!page.contains("<b>") && !visitor_page("Studio", &[]).contains("It shares"));
    }

    #[test]
    fn a_visitor_never_reads_why_a_page_failed_in_technical_words() {
        let page = |technical| {
            let (status, _, body) = page_failed("photos", CHECK_APP, technical);
            assert_eq!(status, if technical.contains("timed out") { 504 } else { 502 });
            let super::WebBody::Page(body) = body else { panic!() };
            String::from_utf8(body).unwrap()
        };
        let texts = [
            page("TLS handshake with photos.example.com failed: bad certificate"),
            page("HTTP handshake failed: connection closed"),
            page("Upstream timed out."),
            page("Response body error: length limit exceeded"),
            visitor_page("Studio", &[]),
            visitor_page("Studio", &["photos".into()]),
            INTERNET_NOT_SHARED.into(),
            LOCAL_NETWORK_NOT_SHARED.into(),
        ];
        assert!(texts[0].starts_with("photos isn't answering.") && texts[3].contains("too big"));
        for text in texts {
            for word in ["TLS", "handshake", "pstream", "length limit", "web server", "port", "Response body"] {
                assert!(!text.replace("viewport", "").contains(word), "{word:?} in {text}");
            }
        }
    }

    #[tokio::test]
    async fn shared_web_stream_delivers_events_before_the_response_finishes() {
        use super::{ServiceSpec, WebBody, proxy_to_shared_service};
        use http_body_util::BodyExt as _;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let spec = ServiceSpec::parse("events", &format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let (finish, wait) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.read_exact(&mut [0; 4]).await.unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n9\r\ndata: 1\n\n\r\n").await.unwrap();
            wait.await.unwrap();
            socket.write_all(b"0\r\n\r\n").await.unwrap();
        });
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let (status, _, body) = proxy_to_shared_service(&spec, "/agent/events", "GET", "/", &[], Vec::new()).await;
            assert_eq!(status, 200);
            let WebBody::Stream(mut body) = body else { panic!() };
            assert_eq!(body.frame().await.unwrap().unwrap().data_ref().unwrap().as_ref(), b"data: 1\n\n");
            finish.send(()).unwrap();
            server.await.unwrap();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn sctp_http_lists_and_proxies_shared_web_servers() {
        use super::{ServiceSpec, proxy_to_shared_service, split_shared_app_path};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        // Spin up a tiny local HTTP server to act as a user's shared port.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let resp = if req.starts_with("GET /hello") {
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: 17\r\nConnection: close\r\n\r\n<h1>hi-local</h1>"
                } else {
                    "HTTP/1.1 302 Found\r\nLocation: /hello\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let spec = ServiceSpec::parse("demo", &format!("http://{addr}")).unwrap();
        assert_eq!(split_shared_app_path("/agent/demo/hello"), Some(("agent", "demo".into(), Some("/hello"))));

        // 1. HTML response gets proxied and stamps `__ayc_service=demo` cookie for root-relative assets.
        let (status, headers, body) = proxy_to_shared_service(&spec, "/agent/demo", "GET", "/hello", &[], Vec::new()).await;
        assert_eq!(status, 200);
        let super::WebBody::Stream(body) = body else { panic!() };
        let data = http_body_util::BodyExt::collect(body).await.unwrap().to_bytes();
        assert_eq!(&data[..], b"<h1>hi-local</h1>");
        assert!(headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("set-cookie") && v.contains("__ayc_service=demo")));

        // 2. Relative Location redirect is rewritten under `/agent/demo`.
        let (status2, headers2, _) = proxy_to_shared_service(&spec, "/agent/demo", "GET", "/go", &[], Vec::new()).await;
        assert_eq!(status2, 302);
        assert!(headers2.iter().any(|(k, v)| k.eq_ignore_ascii_case("location") && v == "/agent/demo/hello"));

        let _ = server_task.await;
    }
}
