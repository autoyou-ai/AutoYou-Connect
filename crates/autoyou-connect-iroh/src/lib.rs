// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AutoYou Connect over Iroh (QUIC with TLS 1.3 raw public keys).
//!
//! The wire behaviour matches the AutoYou Iroh hosts: one frame per
//! unidirectional QUIC stream, prioritised by lane, realtime frames reset
//! with [`MEDIA_EXPIRED_CODE`] when late, and the admission exporter
//! `EXPORTER-AutoYou-session-v1` / `autoyou/admission/1`.
//!
//! No signaling server is involved. The ticket carries the host key plus
//! address hints; [`NetworkMode`] decides which hints exist:
//!
//! * `Direct` — no relay, no discovery: LAN, VPN, Tailscale, WSL and Docker
//!   with a published UDP port, or a port-forwarded host.
//! * `Relays` — your own relays (for example AutoYou's `iroh-relay`
//!   service) for NAT traversal; they only see end-to-end encrypted packets.
//! * `Public` — Iroh's public relays plus hole punching (the address is
//!   not published to discovery DNS; the ticket carries it).
//! * `Loopback` — tests and same-machine use.

use async_trait::async_trait;
use autoyou_connect_core::{Delivery, Link, LinkAcceptor, LinkConnector, LinkError, LinkInfo, SharedLink};
use autoyou_connect_wire::{
    EXPORTER_CONTEXT, EXPORTER_LABEL, Frame, FrameHeader, HEADER_BYTES, Lane, MEDIA_EXPIRED_CODE, PAIR_ALPN, ROOM_PAIR_ALPN,
    ROOM_SESSION_ALPN, SESSION_ALPN,
};
use iroh::endpoint::{Connection, PortmapperConfig, QuicTransportConfig, ReadError, ReadExactError, RecvStream, VarInt, presets};
use iroh::{Endpoint, EndpointAddr, RelayConfig, RelayMap, RelayMode, RelayUrl, SecretKey, TransportAddr};
use iroh_tickets::endpoint::EndpointTicket;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, watch};

#[cfg(test)]
mod inbound_tests;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
const PAYLOAD_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_INBOUND_BYTES: usize = 32 * 1024 * 1024;
const MAX_CONCURRENT_READS: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkMode {
    Direct,
    /// Pure raw RFC 9000 QUIC via `noq` (zero relay/magic-socket overhead).
    Quic,
    Relays(Vec<String>),
    Public,
    Loopback,
}

impl std::str::FromStr for NetworkMode {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value.trim().to_ascii_lowercase().as_str() {
            "direct" | "lan" => Self::Direct,
            "quic" | "noq" => Self::Quic,
            "public" | "n0" | "internet" => Self::Public,
            "loopback" | "local" => Self::Loopback,
            other if other.starts_with("https://") => {
                let urls: Vec<_> = value.split(',').map(str::trim).map(str::to_owned).collect();
                validate_relays(&urls)?;
                Self::Relays(urls)
            }
            _ => return Err("Use direct, quic, public, loopback or an HTTPS relay address.".into()),
        })
    }
}

fn validate_relays(urls: &[String]) -> Result<(), String> {
    let error = "Enter up to eight HTTPS relay addresses without paths, passwords or query strings.";
    if !(1..=8).contains(&urls.len()) {
        return Err(error.into());
    }
    for raw in urls {
        if raw.len() > 512 || raw.contains(['@', '\\']) || raw.chars().any(char::is_whitespace) {
            return Err(error.into());
        }
        let url = raw.parse::<RelayUrl>().map_err(|_| error)?;
        if url.scheme() != "https"
            || !url.has_host()
            || url.port() == Some(0)
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(error.into());
        }
    }
    Ok(())
}

#[test]
fn validate_every_relay_without_echoing_input() {
    assert!(
        matches!("https://relay.example.org, https://second.example.org:8443/".parse::<NetworkMode>(), Ok(NetworkMode::Relays(r)) if r.len()==2)
    );
    for bad in [
        "http://relay.example.org",
        "https://",
        "https://example.org,http://example.org",
        "https://example.org,",
        "https://name:fixture@example.org",
        "https://example.org?key=fixture",
        "https://example.org/path",
        "https://example.org#fixture",
        "unknown-fixture",
    ] {
        assert!(!bad.parse::<NetworkMode>().unwrap_err().contains("fixture"));
    }
}

#[derive(Debug, Clone)]
pub struct IrohConfig {
    pub mode: NetworkMode,
    /// Fixed UDP port (so Docker/WSL/routers can forward it); 0 = ephemeral.
    pub port: u16,
    /// Extra addresses to advertise in tickets (a WSL host IP, a NAT's
    /// public address with a forwarded port, a Docker host address).
    pub advertise: Vec<SocketAddr>,
}

impl Default for IrohConfig {
    fn default() -> Self {
        Self { mode: NetworkMode::Direct, port: 0, advertise: Vec::new() }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum IrohError {
    #[error("invalid configuration: {0}")]
    Config(String),
    #[error("endpoint failed to bind: {0}")]
    Bind(String),
}

fn transport_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .max_concurrent_uni_streams(VarInt::from_u32(MAX_CONCURRENT_READS as u32))
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .stream_receive_window(VarInt::from_u32(1024 * 1024))
        .receive_window(VarInt::from_u32(16 * 1024 * 1024))
        .send_window(16 * 1024 * 1024)
        .keep_alive_interval(Duration::from_secs(10))
        .build()
}

/// One Iroh endpoint for this device, usable as host and client at once.
#[derive(Clone)]
pub struct IrohTransport {
    endpoint: Endpoint,
    local_id: [u8; 32],
    config: IrohConfig,
}

impl IrohTransport {
    pub async fn bind(seed: &[u8; 32], config: IrohConfig) -> Result<Self, IrohError> {
        let secret = SecretKey::from_bytes(seed);
        let alpns = vec![PAIR_ALPN.to_vec(), SESSION_ALPN.to_vec()];
        // No discovery publishing in any mode: tickets already carry the
        // route, so this device's addresses never go to a lookup service.
        let mut builder = Endpoint::builder(presets::Minimal)
            .crypto_provider(autoyou_connect_tls::provider())
            .clear_address_lookup()
            .secret_key(secret)
            .alpns(alpns)
            .transport_config(transport_config());
        builder = match &config.mode {
            NetworkMode::Loopback => builder
                .clear_ip_transports()
                .bind_addr(SocketAddr::from((Ipv4Addr::LOCALHOST, config.port)))
                .map_err(|e| IrohError::Config(e.to_string()))?
                .relay_mode(RelayMode::Disabled)
                .portmapper_config(PortmapperConfig::Disabled),
            NetworkMode::Direct => {
                let mut builder = builder.relay_mode(RelayMode::Disabled).portmapper_config(PortmapperConfig::Disabled);
                if config.port != 0 {
                    builder = builder
                        .clear_ip_transports()
                        .bind_addr(SocketAddr::from((Ipv4Addr::UNSPECIFIED, config.port)))
                        .map_err(|e| IrohError::Config(e.to_string()))?
                        .bind_addr(SocketAddr::from((Ipv6Addr::UNSPECIFIED, config.port)))
                        .map_err(|e| IrohError::Config(e.to_string()))?;
                }
                builder
            }
            NetworkMode::Quic => {
                // In pure `noq` QUIC mode, `config.port` belongs to `NoqTransport`;
                // keep an ephemeral local Iroh endpoint available for dialing legacy/Iroh tickets.
                builder.relay_mode(RelayMode::Disabled).portmapper_config(PortmapperConfig::Disabled)
            }
            NetworkMode::Relays(urls) => {
                validate_relays(urls).map_err(IrohError::Config)?;
                let map = RelayMap::empty();
                for url in urls {
                    let url: RelayUrl = url.parse().map_err(|_| IrohError::Config("Invalid relay address".into()))?;
                    map.insert(url.clone(), Arc::new(RelayConfig::new(url, None)));
                }
                builder.relay_mode(RelayMode::Custom(map))
            }
            NetworkMode::Public => builder.relay_mode(RelayMode::Default),
        };
        for address in &config.advertise {
            builder = builder.external_addr(*address);
        }
        let endpoint = builder.bind().await.map_err(|e| IrohError::Bind(e.to_string()))?;
        Ok(Self { local_id: *endpoint.id().as_bytes(), endpoint, config })
    }

    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub fn local_id(&self) -> [u8; 32] {
        self.local_id
    }

    pub fn mode(&self) -> &NetworkMode {
        &self.config.mode
    }

    /// Wait until a relay connection is up (relay modes) so tickets carry a
    /// relay hint. Direct/quic/loopback modes return at once.
    pub async fn wait_online(&self, timeout: Duration) -> bool {
        match self.config.mode {
            NetworkMode::Direct | NetworkMode::Quic | NetworkMode::Loopback => true,
            _ => tokio::time::timeout(timeout, self.endpoint.online()).await.is_ok(),
        }
    }

    /// The routing text for tickets: endpoint key plus current address hints.
    pub fn route(&self) -> String {
        let mut address = self.endpoint.addr();
        let bound = self.endpoint.bound_sockets();
        if self.config.mode == NetworkMode::Loopback {
            address = EndpointAddr::new(self.endpoint.id())
                .with_addrs(bound.iter().filter(|s| s.ip().is_loopback()).map(|s| TransportAddr::Ip(*s)));
        } else {
            let mut hints: Vec<TransportAddr> = address.addrs.iter().cloned().collect();
            for socket in bound.iter().filter(|s| !s.ip().is_unspecified()) {
                hints.push(TransportAddr::Ip(*socket));
            }
            for socket in &self.config.advertise {
                hints.push(TransportAddr::Ip(*socket));
            }
            if !hints.iter().any(|hint| matches!(hint, TransportAddr::Ip(_))) {
                // No interface address reported yet: fall back to the port on
                // every local interface we can name.
                for socket in bound.iter().filter(|s| s.ip().is_unspecified()) {
                    for ip in local_ips() {
                        if ip.is_ipv4() == socket.is_ipv4() {
                            hints.push(TransportAddr::Ip(SocketAddr::new(ip, socket.port())));
                        }
                    }
                }
            }
            address = EndpointAddr::new(self.endpoint.id()).with_addrs(hints);
        }
        EndpointTicket::new(address).to_string()
    }

    pub fn acceptor(&self) -> IrohAcceptor {
        let (tx, rx) = mpsc::channel(64);
        let endpoint = self.endpoint.clone();
        let local_id = self.local_id;
        let handshakes = Arc::new(tokio::sync::Semaphore::new(64));
        tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let Ok(permit) = handshakes.clone().try_acquire_owned() else {
                    tracing::debug!("dropping incoming QUIC handshake: concurrency limit reached");
                    continue;
                };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let connection = match tokio::time::timeout(CONNECT_TIMEOUT, incoming).await {
                        Ok(Ok(connection)) => connection,
                        Ok(Err(error)) => {
                            tracing::debug!(%error, "incoming QUIC handshake failed");
                            return;
                        }
                        Err(_) => return,
                    };
                    match IrohLink::new(connection, local_id, false) {
                        Ok(link) => {
                            let _ = tx.send(Arc::new(link) as SharedLink).await;
                        }
                        Err(error) => tracing::debug!(%error, "rejected incoming link"),
                    }
                });
            }
        });
        IrohAcceptor { rx: Mutex::new(rx) }
    }

    pub fn connector(&self) -> IrohConnector {
        IrohConnector { endpoint: self.endpoint.clone(), local_id: self.local_id }
    }

    pub async fn close(&self) {
        self.endpoint.close().await;
    }
}

fn local_ips() -> Vec<IpAddr> {
    // Learn the preferred outbound interface address without sending: a UDP
    // "connect" only selects a route.
    let mut ips = Vec::new();
    for (bind, probe) in [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")] {
        if let Ok(socket) = std::net::UdpSocket::bind(bind)
            && socket.connect(probe).is_ok()
            && let Ok(local) = socket.local_addr()
            && !local.ip().is_unspecified()
        {
            ips.push(local.ip());
        }
    }
    ips
}

pub struct IrohAcceptor {
    rx: Mutex<mpsc::Receiver<SharedLink>>,
}

#[async_trait]
impl LinkAcceptor for IrohAcceptor {
    async fn accept(&self) -> Option<SharedLink> {
        self.rx.lock().await.recv().await
    }
}

pub struct IrohConnector {
    endpoint: Endpoint,
    local_id: [u8; 32],
}

#[async_trait]
impl LinkConnector for IrohConnector {
    async fn connect(&self, route: &str, protocol: &[u8]) -> Result<SharedLink, LinkError> {
        let ticket: EndpointTicket = route.trim().parse().map_err(|_| LinkError::Connect("invalid endpoint ticket".into()))?;
        let connection = tokio::time::timeout(CONNECT_TIMEOUT, self.endpoint.connect(ticket.endpoint_addr().clone(), protocol))
            .await
            .map_err(|_| LinkError::Connect("timed out reaching the host".into()))?
            .map_err(|e| LinkError::Connect(e.to_string()))?;
        Ok(Arc::new(IrohLink::new(connection, self.local_id, true).map_err(|e| LinkError::Connect(e.to_string()))?))
    }
}

struct PermittedFrame {
    frame: Frame,
    _permit: OwnedSemaphorePermit,
}

/// One QUIC connection carrying AutoYou frames.
pub struct IrohLink {
    connection: Connection,
    info: LinkInfo,
    inbound: Mutex<mpsc::Receiver<PermittedFrame>>,
    closed: watch::Receiver<Option<String>>,
}

impl IrohLink {
    fn new(connection: Connection, local_id: [u8; 32], initiator: bool) -> Result<Self, LinkError> {
        let protocol = connection.alpn().to_vec();
        if ![PAIR_ALPN, SESSION_ALPN, ROOM_PAIR_ALPN, ROOM_SESSION_ALPN].contains(&protocol.as_slice()) {
            connection.close(VarInt::from_u32(1), b"unsupported protocol");
            return Err(LinkError::Connect("unsupported protocol".into()));
        }
        let mut exporter = [0u8; 32];
        connection
            .export_keying_material(&mut exporter, EXPORTER_LABEL, EXPORTER_CONTEXT)
            .map_err(|_| LinkError::Connect("keying material export failed".into()))?;
        let key_exchange = connection
            .handshake_data()
            .and_then(|any| any.downcast::<noq::crypto::rustls::HandshakeData>().ok())
            .and_then(|hd| hd.negotiated_key_exchange_group)
            .map(autoyou_connect_tls::group_name);
        let info = LinkInfo {
            transport: "iroh",
            local_id,
            remote_id: *connection.remote_id().as_bytes(),
            protocol,
            exporter,
            initiator,
            path: "quic/iroh".into(),
            key_exchange,
        };
        let (tx, rx) = mpsc::channel(512);
        let (closed_tx, closed_rx) = watch::channel(None);
        tokio::spawn(read_streams(connection.clone(), tx, closed_tx));
        Ok(Self { connection, info, inbound: Mutex::new(rx), closed: closed_rx })
    }
}

async fn read_streams(connection: Connection, tx: mpsc::Sender<PermittedFrame>, closed: watch::Sender<Option<String>>) {
    let budget = Arc::new(Semaphore::new(MAX_INBOUND_BYTES));
    let readers = Arc::new(Semaphore::new(MAX_CONCURRENT_READS));
    let reason = loop {
        tokio::select! {
            stream = connection.accept_uni() => {
                let mut stream = match stream {
                    Ok(stream) => stream,
                    Err(error) => break error.to_string(),
                };
                let Ok(permit) = readers.clone().try_acquire_owned() else {
                    let _ = stream.stop(VarInt::from_u32(1));
                    connection.close(VarInt::from_u32(1), b"stream limit");
                    break "stream limit".to_string();
                };
                let (tx, budget, connection) = (tx.clone(), budget.clone(), connection.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(reason) = read_one(&mut stream, &tx, &budget).await {
                        connection.close(VarInt::from_u32(2), reason.as_bytes());
                    }
                });
            }
            error = connection.closed() => break error.to_string(),
        }
    };
    let _ = closed.send(Some(reason));
}

/// Read exactly one frame from a unidirectional stream.
async fn read_one(stream: &mut RecvStream, tx: &mpsc::Sender<PermittedFrame>, budget: &Arc<Semaphore>) -> Result<(), String> {
    let mut header = [0u8; HEADER_BYTES];
    match tokio::time::timeout(HEADER_TIMEOUT, stream.read_exact(&mut header)).await {
        Ok(Ok(())) => {}
        // A realtime writer may expire before its header arrives.
        Ok(Err(ReadExactError::ReadError(ReadError::Reset(code)))) if code == VarInt::from_u32(MEDIA_EXPIRED_CODE) => {
            return Ok(());
        }
        Ok(Err(_)) => return Ok(()),
        Err(_) => return Err("frame header timeout".into()),
    }
    let header = FrameHeader::decode(&header).map_err(|e| e.to_string())?;
    // Bound memory before allocating the payload, and hold the permit until `recv()` consumes the frame.
    let bytes_permit =
        budget.clone().try_acquire_many_owned(header.length.max(1) as u32).map_err(|_| "inbound backpressure".to_string())?;
    let mut payload = vec![0u8; header.length];
    match tokio::time::timeout(PAYLOAD_TIMEOUT, stream.read_exact(&mut payload)).await {
        Ok(Ok(())) => {}
        Ok(Err(ReadExactError::ReadError(ReadError::Reset(code)))) if code == VarInt::from_u32(MEDIA_EXPIRED_CODE) => {
            return Ok(());
        }
        Ok(Err(_)) => return Ok(()),
        Err(_) => return Err("frame payload timeout".into()),
    }
    // One frame per stream: a hidden trailing payload is a violation.
    let mut trailing = [0u8; 1];
    match tokio::time::timeout(HEADER_TIMEOUT, stream.read(&mut trailing)).await {
        Ok(Ok(None)) => {}
        Ok(Ok(Some(_))) => return Err("trailing bytes after frame".into()),
        Ok(Err(_)) => return Ok(()),
        Err(_) => return Err("frame finish timeout".into()),
    }
    let frame = Frame {
        lane: header.lane,
        generation: header.generation,
        stream_id: header.stream_id,
        sequence: header.sequence,
        payload,
    };
    let permitted = PermittedFrame { frame, _permit: bytes_permit };
    if header.lane.realtime() {
        // Never let realtime traffic stall behind a slow consumer.
        let _ = tx.try_send(permitted);
    } else if tx.send(permitted).await.is_err() {
        return Err("link dropped".into());
    }
    Ok(())
}

#[async_trait]
impl Link for IrohLink {
    fn info(&self) -> &LinkInfo {
        &self.info
    }

    async fn send(&self, frame: Frame, delivery: Delivery) -> Result<(), LinkError> {
        let header = frame.header().encode().map_err(|_| LinkError::Send)?;
        let priority = 16 - i32::from(frame.lane.priority());
        let lane = frame.lane;
        let write = async {
            let mut send = self.connection.open_uni().await.map_err(|e| LinkError::Closed(e.to_string()))?;
            send.set_priority(priority).map_err(|_| LinkError::Send)?;
            let result = async {
                send.write_all(&header).await.map_err(|_| LinkError::Send)?;
                send.write_all(&frame.payload).await.map_err(|_| LinkError::Send)?;
                send.finish().map_err(|_| LinkError::Send)?;
                // Enrollment runs in lock-step and may be followed by a close:
                // wait until the peer has the frame, as the AutoYou hosts do.
                if lane == Lane::Enrollment {
                    tokio::time::timeout(Duration::from_secs(10), send.stopped())
                        .await
                        .map_err(|_| LinkError::Send)?
                        .map_err(|_| LinkError::Send)?;
                }
                Ok::<(), LinkError>(())
            }
            .await;
            if result.is_err() {
                let _ = send.reset(VarInt::from_u32(MEDIA_EXPIRED_CODE));
            }
            result
        };
        match delivery {
            Delivery::Reliable => write.await,
            Delivery::Realtime { max_age } => tokio::time::timeout(max_age, write).await.map_err(|_| LinkError::Expired)?,
        }
    }

    async fn recv(&self) -> Result<Frame, LinkError> {
        let mut inbound = self.inbound.lock().await;
        match inbound.recv().await {
            Some(PermittedFrame { frame, _permit }) => Ok(frame),
            None => Err(LinkError::Closed(self.closed.borrow().clone().unwrap_or_else(|| "connection closed".into()))),
        }
    }

    fn close(&self, code: u32, reason: &str) {
        self.connection.close(VarInt::from_u32(code), reason.as_bytes());
    }

    async fn closed(&self) -> String {
        self.connection.closed().await.to_string()
    }
}
