// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! # AutoYou Connect
//!
//! One object, [`ConnectNode`], gives an app secure private two-way
//! communication with other devices:
//!
//! ```no_run
//! # async fn demo() -> Result<(), autoyou_connect::NodeError> {
//! use autoyou_connect::{ConnectNode, NodeOptions, Credentials};
//! // Host: share an already-running web app and hand out a ticket.
//! let host = ConnectNode::start(NodeOptions::named("Studio Mac")).await?;
//! host.share("web", "http://127.0.0.1:3000")?;
//! let ticket = host.ticket(None)?;                    // text or QR code
//!
//! // Peer: join, then use the app through a local port.
//! let peer = ConnectNode::start(NodeOptions::named("Phone")).await?;
//! let session = peer.join(&ticket, &Credentials::none()).await?;
//! let local = autoyou_connect::http::forward(session.session().clone(), "web", "127.0.0.1:0".parse().unwrap()).await?;
//! println!("open {}", local.url());
//! session.chat("hi!").await?;
//! # Ok(()) }
//! ```
//!
//! Transports: Iroh QUIC by default ([`NetworkMode`]); WebRTC data channels
//! via [`ConnectNode::upgrade_to_webrtc`] or the `webrtc` module for
//! QR/copy-paste/HTTP signaling. Security: [`SecurityMode`] — invitation,
//! reusable link, password, password + authenticator.

use async_trait::async_trait;
use autoyou_connect_auth::store::StateDir;
use autoyou_connect_core::{
    ClientRegistry, HostAuthority, IncomingStream, JoinOutcome, LinkAcceptor, LinkConnector, LinkError, Session, SessionRole,
    SharedLink,
};
use autoyou_connect_http::{HttpEnvelopeHandler, ServiceSpec, ServiceTable, is_service_stream, serve_stream};
use autoyou_connect_quic::{NoqConnector, NoqTransport, QuicConfig};
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, mpsc};
use zeroize::Zeroizing;

pub use autoyou_connect_auth as auth;
pub use autoyou_connect_core as core;
pub use autoyou_connect_core::{ConnectError, Credentials, SessionEvent, client::HostSummary};
pub use autoyou_connect_http as http;
pub use autoyou_connect_iroh::{IrohConfig, NetworkMode};
pub use autoyou_connect_quic as quic;
#[cfg(feature = "webrtc")]
pub use autoyou_connect_webrtc as webrtc;
pub use autoyou_connect_wire as wire;
pub use autoyou_connect_wire::ticket::{ConnectTicket, SecurityMode};

#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    #[error(transparent)]
    Connect(#[from] ConnectError),
    #[error(transparent)]
    Http(#[from] autoyou_connect_http::HttpError),
    #[error("transport: {0}")]
    Transport(String),
    #[error("invalid input: {0}")]
    Invalid(String),
}

impl From<autoyou_connect_auth::AuthError> for NodeError {
    fn from(error: autoyou_connect_auth::AuthError) -> Self {
        Self::Connect(error.into())
    }
}

impl From<autoyou_connect_wire::ProtocolError> for NodeError {
    fn from(error: autoyou_connect_wire::ProtocolError) -> Self {
        Self::Connect(error.into())
    }
}

#[derive(Debug, Clone)]
pub struct NodeOptions {
    /// State directory; `None` resolves `AUTOYOU_CONNECT_HOME`,
    /// `AUTOYOU_TEST_ROOT` or the platform default. Mobile apps pass their
    /// sandbox directory.
    pub state_dir: Option<PathBuf>,
    pub name: String,
    pub network: IrohConfig,
    /// Accept incoming peers (host role). A pure client can turn this off.
    pub accept: bool,
    #[cfg(feature = "webrtc")]
    pub webrtc: autoyou_connect_webrtc::WebRtcConfig,
}

impl NodeOptions {
    pub fn named(name: &str) -> Self {
        Self {
            state_dir: None,
            name: name.to_string(),
            network: IrohConfig::default(),
            accept: true,
            #[cfg(feature = "webrtc")]
            webrtc: autoyou_connect_webrtc::WebRtcConfig::default(),
        }
    }
}

/// A live session plus the streams the remote opened that were not for a
/// shared service (application-defined streams).
#[derive(Clone)]
pub struct PeerSession {
    session: Session,
    app_streams: Arc<Mutex<mpsc::Receiver<IncomingStream>>>,
}

impl std::ops::Deref for PeerSession {
    type Target = Session;
    fn deref(&self) -> &Session {
        &self.session
    }
}

impl PeerSession {
    pub fn session(&self) -> &Session {
        &self.session
    }
    /// Streams opened by the remote side that are not service requests.
    pub async fn accept_app_stream(&self) -> Option<IncomingStream> {
        self.app_streams.lock().await.recv().await
    }
}

struct NodeInner {
    profile_lock: Mutex<Option<std::fs::File>>,
    stopped: tokio::sync::watch::Sender<bool>,
    seed: Zeroizing<[u8; 32]>,
    iroh: autoyou_connect_iroh::IrohTransport,
    quic: NoqTransport,
    prefer_quic: bool,
    host: Arc<HostAuthority>,
    client: Arc<ClientRegistry>,
    services: ServiceTable,
    accept_enabled: std::sync::atomic::AtomicBool,
    incoming_tx: mpsc::Sender<PeerSession>,
    incoming_rx: Mutex<mpsc::Receiver<PeerSession>>,
    #[cfg(feature = "webrtc")]
    webrtc: autoyou_connect_webrtc::WebRtcConfig,
}

/// Multi-transport dialer supporting direct `noq` QUIC (`quic://`) and Iroh QUIC
/// (`EndpointTicket`) with automatic fallback when a ticket carries both hints.
struct HybridConnector {
    noq: NoqConnector,
    iroh: autoyou_connect_iroh::IrohConnector,
    prefer_quic: bool,
    quic_hint: Option<String>,
}

#[async_trait]
impl LinkConnector for HybridConnector {
    async fn connect(&self, route: &str, protocol: &[u8]) -> Result<SharedLink, LinkError> {
        let trimmed = route.trim();
        if trimmed.starts_with("quic://") {
            return self.noq.connect(trimmed, protocol).await;
        }
        if let Some(q) = &self.quic_hint {
            if self.prefer_quic {
                // Leave the relay path time to connect when direct UDP is unavailable.
                if let Ok(Ok(link)) = tokio::time::timeout(Duration::from_secs(4), self.noq.connect(q, protocol)).await {
                    return Ok(link);
                }
                return self.iroh.connect(trimmed, protocol).await;
            }
            match self.iroh.connect(trimmed, protocol).await {
                Ok(link) => return Ok(link),
                Err(iroh_err) => return self.noq.connect(q, protocol).await.or(Err(iroh_err)),
            }
        }
        self.iroh.connect(trimmed, protocol).await
    }
}

/// This device on the Connect network: both a host and a client across `noq` QUIC, `iroh` QUIC, and `webrtc`.
#[derive(Clone)]
pub struct ConnectNode {
    inner: Arc<NodeInner>,
}

impl ConnectNode {
    pub async fn start(options: NodeOptions) -> Result<Self, NodeError> {
        let dir = match &options.state_dir {
            Some(path) => StateDir::open(path)?,
            None => StateDir::open_default()?,
        };
        let profile_lock = std::fs::File::options()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(dir.root().join(".profile.lock"))
            .map_err(|e| NodeError::Invalid(e.to_string()))?;
        profile_lock.try_lock().map_err(|e| {
            NodeError::Invalid(format!(
                "Could not lock this profile. Close the other instance or use a different data folder. {e}"
            ))
        })?;
        let seed = dir.identity()?;
        let prefer_quic = options.network.mode == NetworkMode::Quic;
        let quic_bind = match options.network.mode {
            NetworkMode::Loopback => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            NetworkMode::Quic => SocketAddr::from((Ipv4Addr::UNSPECIFIED, options.network.port)),
            _ => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        };
        let quic = NoqTransport::bind(&seed, QuicConfig { bind: quic_bind, advertise: options.network.advertise.clone() })
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let iroh = autoyou_connect_iroh::IrohTransport::bind(&seed, options.network.clone())
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let local_id = iroh.local_id();
        let host = Arc::new(HostAuthority::open(dir.clone(), local_id, &options.name)?);
        let client = Arc::new(ClientRegistry::open(dir, local_id)?);
        let services = ServiceTable::from_json_map(&host.snapshot().services);
        let (incoming_tx, incoming_rx) = mpsc::channel(64);
        let node = Self {
            inner: Arc::new(NodeInner {
                profile_lock: Mutex::new(Some(profile_lock)),
                stopped: tokio::sync::watch::channel(false).0,
                seed,
                iroh,
                quic,
                prefer_quic,
                host,
                client,
                services,
                accept_enabled: std::sync::atomic::AtomicBool::new(options.accept),
                incoming_tx,
                incoming_rx: Mutex::new(incoming_rx),
                #[cfg(feature = "webrtc")]
                webrtc: options.webrtc.clone(),
            }),
        };
        node.spawn_route_refresh();
        node.spawn_accept_loop();
        Ok(node)
    }

    pub fn accept_enabled(&self) -> bool {
        self.inner.accept_enabled.load(std::sync::atomic::Ordering::Acquire)
    }

    pub fn set_accept_enabled(&self, enabled: bool) {
        self.inner.accept_enabled.store(enabled, std::sync::atomic::Ordering::Release);
    }

    fn current_route(&self) -> String {
        if self.inner.prefer_quic
            && let Some(q) = self.inner.quic.route()
        {
            return q;
        }
        self.inner.iroh.route()
    }

    /// Keep the host's advertised route current so peers reconnect after
    /// address or relay changes.
    fn spawn_route_refresh(&self) {
        self.inner.host.set_route(self.current_route());
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(20)).await;
                let Some(inner) = weak.upgrade() else { return };
                let node = ConnectNode { inner };
                node.inner.host.set_route(node.current_route());
            }
        });
    }

    fn spawn_accept_loop(&self) {
        let iroh_acceptor: Arc<dyn LinkAcceptor> = Arc::new(self.inner.iroh.acceptor());
        let noq_acceptor: Arc<dyn LinkAcceptor> = Arc::new(self.inner.quic.acceptor());
        for acceptor in [iroh_acceptor, noq_acceptor] {
            let weak = Arc::downgrade(&self.inner);
            tokio::spawn(async move {
                while let Some(link) = acceptor.accept().await {
                    let Some(inner) = weak.upgrade() else { return };
                    if !inner.accept_enabled.load(std::sync::atomic::Ordering::Acquire) {
                        link.close(1, "this device is in client-only mode");
                        continue;
                    }
                    let this = ConnectNode { inner };
                    tokio::spawn(async move {
                        if let Some(session) = this.inner.host.admit_session(link).await {
                            let peer = this.attach(session);
                            let _ = this.inner.incoming_tx.try_send(peer);
                        }
                    });
                }
            });
        }
    }

    /// Route a session's incoming streams: shared services, in-band WebRTC
    /// upgrades (host side), and everything else to the application.
    fn attach(&self, session: Session) -> PeerSession {
        session.set_envelope_handler(Some(Arc::new(HttpEnvelopeHandler(self.inner.services.clone()))));
        let (app_tx, app_rx) = mpsc::channel(64);
        let node = Arc::downgrade(&self.inner);
        let routed = session.clone();
        tokio::spawn(async move {
            while let Some(incoming) = routed.accept_stream().await {
                let Some(inner) = node.upgrade() else { return };
                if is_service_stream(&incoming) {
                    tokio::spawn(serve_stream(incoming, inner.services.clone()));
                    continue;
                }
                let kind = incoming.metadata().get("kind").and_then(|v| v.as_str()).unwrap_or_default().to_string();
                #[cfg(feature = "webrtc")]
                if kind == "webrtc-signal" && routed.role() == SessionRole::Host {
                    let this = ConnectNode { inner };
                    tokio::spawn(async move {
                        match autoyou_connect_webrtc::upgrade_answer(incoming, &this.inner.webrtc, &this.inner.seed).await {
                            Ok(link) => {
                                if let Some(session) = this.inner.host.admit_session(Arc::new(link)).await {
                                    let peer = this.attach(session);
                                    let _ = this.inner.incoming_tx.try_send(peer);
                                }
                            }
                            Err(error) => tracing::info!(%error, "webrtc upgrade failed"),
                        }
                    });
                    continue;
                }
                let _ = kind;
                if let Err(mpsc::error::TrySendError::Full(incoming) | mpsc::error::TrySendError::Closed(incoming)) =
                    app_tx.try_send(incoming)
                {
                    incoming.reject("not accepted by the application").await;
                }
            }
        });
        PeerSession { session, app_streams: Arc::new(Mutex::new(app_rx)) }
    }

    pub fn endpoint_id(&self) -> String {
        self.inner.host.endpoint_id().to_string()
    }

    pub fn host(&self) -> &HostAuthority {
        &self.inner.host
    }

    pub fn client(&self) -> &ClientRegistry {
        &self.inner.client
    }

    pub fn iroh(&self) -> &autoyou_connect_iroh::IrohTransport {
        &self.inner.iroh
    }

    pub fn quic(&self) -> &NoqTransport {
        &self.inner.quic
    }

    pub fn services(&self) -> &ServiceTable {
        &self.inner.services
    }

    /// Wait for relay connectivity (relay/public modes) before issuing tickets.
    pub async fn wait_online(&self, timeout: Duration) -> bool {
        self.inner.iroh.wait_online(timeout).await
    }

    /// An `autoyou-connect://connect#t=...` link for this host in its current
    /// security mode. It is self-contained: any AutoYou app (or this
    /// library) interprets it without contacting a server.
    pub fn ticket(&self, ttl: Option<Duration>) -> Result<String, NodeError> {
        Ok(self.ticket_struct(ttl)?.link()?)
    }

    pub fn ticket_struct(&self, ttl: Option<Duration>) -> Result<ConnectTicket, NodeError> {
        let mut ticket = self.inner.host.ticket(self.current_route(), ttl.map(|d| d.as_millis() as u64))?;
        ticket.quic = self.inner.quic.route();
        Ok(ticket)
    }

    /// Share a local app: `target` like `3000`, `http://127.0.0.1:3000`,
    /// `https://localhost:8443`, `tcp://127.0.0.1:5432`.
    pub fn share(&self, name: &str, target: &str) -> Result<ServiceSpec, NodeError> {
        let spec = ServiceSpec::parse(name, target)?;
        let json = spec.to_json();
        self.inner.host.update(|state| {
            state.services.insert(spec.name.clone(), json);
            Ok(())
        })?;
        self.inner.services.insert(spec.clone());
        Ok(spec)
    }

    /// Share the host's internet connection ("full web") as an HTTP proxy
    /// service. Peers pairing from now on get the `proxy` scope; existing
    /// peers need [`HostAuthority::set_peer_scopes`]. `allow_lan` also lets
    /// peers reach the host's loopback and private networks.
    pub fn share_proxy(&self, name: &str, allow_lan: bool) -> Result<ServiceSpec, NodeError> {
        let spec = self.share(name, if allow_lan { "proxy://lan" } else { "proxy" })?;
        let mut scopes = self.inner.host.snapshot().scopes;
        if !scopes.iter().any(|s| s == wire::scope::PROXY) {
            scopes.push(wire::scope::PROXY.into());
            self.inner.host.set_default_scopes(&scopes)?;
        }
        Ok(spec)
    }

    pub fn unshare(&self, name: &str) -> Result<bool, NodeError> {
        self.inner.host.update(|state| Ok(state.services.remove(name).is_some()))?;
        Ok(self.inner.services.remove(name))
    }

    /// Join a host from a Connect ticket, a deep link, or an AutoYou-Server
    /// pairing answer (JSON).
    pub async fn join(&self, ticket: &str, credentials: &Credentials) -> Result<PeerSession, NodeError> {
        self.join_inner(ticket, credentials, self.inner.prefer_quic).await
    }

    /// Join explicitly preferring direct `noq` QUIC whenever the ticket carries a `quic://` route.
    pub async fn join_quic(&self, ticket: &str, credentials: &Credentials) -> Result<PeerSession, NodeError> {
        self.join_inner(ticket, credentials, true).await
    }

    async fn join_inner(&self, ticket: &str, credentials: &Credentials, prefer_quic: bool) -> Result<PeerSession, NodeError> {
        let text = ticket.trim();
        let outcome = if text.starts_with('{') {
            let connector = HybridConnector {
                noq: self.inner.quic.connector(),
                iroh: self.inner.iroh.connector(),
                prefer_quic,
                quic_hint: None,
            };
            self.inner.client.join_answer(&connector, text).await?
        } else {
            let parsed = ConnectTicket::decode(text)?;
            let connector = HybridConnector {
                noq: self.inner.quic.connector(),
                iroh: self.inner.iroh.connector(),
                prefer_quic,
                quic_hint: parsed.quic.clone(),
            };
            self.inner.client.join(&connector, &parsed, credentials).await?
        };
        match outcome {
            JoinOutcome::Session(session, _) => Ok(self.attach(session)),
            // AutoYou-Server hosts close the pairing link: reconnect by key.
            JoinOutcome::Paired(summary) => self.reconnect(&summary.endpoint_id, credentials).await,
        }
    }

    /// Reconnect to a paired host by its endpoint id.
    pub async fn reconnect(&self, host_id: &str, credentials: &Credentials) -> Result<PeerSession, NodeError> {
        let connector = HybridConnector {
            noq: self.inner.quic.connector(),
            iroh: self.inner.iroh.connector(),
            prefer_quic: self.inner.prefer_quic,
            quic_hint: None,
        };
        let (session, _) = self.inner.client.reconnect(&connector, host_id, credentials).await?;
        Ok(self.attach(session))
    }

    /// Next session a peer opened to this host.
    pub async fn next_session(&self) -> Option<PeerSession> {
        let mut rx = self.inner.incoming_rx.lock().await;
        tokio::select! {biased; ()=self.stopped()=>None, peer=rx.recv()=>peer}
    }

    pub async fn stopped(&self) {
        let _ = self.inner.stopped.subscribe().wait_for(|done| *done).await;
    }
    pub fn is_stopped(&self) -> bool {
        *self.inner.stopped.borrow()
    }

    /// Move a session (client side) onto a WebRTC data channel, negotiated
    /// with one offer and one answer inside the existing session.
    #[cfg(feature = "webrtc")]
    pub async fn upgrade_to_webrtc(&self, peer: &PeerSession, credentials: &Credentials) -> Result<PeerSession, NodeError> {
        if peer.role() != SessionRole::Client {
            return Err(NodeError::Invalid("the joining side offers the WebRTC upgrade".into()));
        }
        let link = autoyou_connect_webrtc::upgrade_offer(peer.session(), &self.inner.webrtc, &self.inner.seed)
            .await
            .map_err(|e| NodeError::Transport(e.to_string()))?;
        let route = self
            .inner
            .client
            .hosts()
            .into_iter()
            .find(|(id, _)| id == peer.remote_id())
            .map(|(_, host)| host.endpoint_ticket)
            .unwrap_or_default();
        let (session, _) = self.inner.client.admit_link(Arc::new(link), None, &route, credentials).await?;
        Ok(self.attach(session))
    }

    pub async fn shutdown(&self) {
        self.inner.stopped.send_replace(true);
        self.inner.quic.close().await;
        self.inner.iroh.close().await;
        self.inner.profile_lock.lock().await.take();
    }
}
