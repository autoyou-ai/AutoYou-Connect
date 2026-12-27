// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The one abstraction every transport implements.
//!
//! A [`Link`] is an authenticated, encrypted, message-oriented connection
//! between two endpoint keys that carries whole AutoYou [`Frame`]s. Iroh
//! (QUIC) and WebRTC (DTLS/SCTP data channels) implement it; tests use
//! [`memory_pair`]. Everything above — enrollment, security modes, chat,
//! calls, media and HTTP — is written once against this trait.

use async_trait::async_trait;
use autoyou_connect_wire::Frame;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, mpsc, watch};

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum LinkError {
    #[error("link closed: {0}")]
    Closed(String),
    #[error("link send failed")]
    Send,
    #[error("realtime frame expired")]
    Expired,
    #[error("connect failed: {0}")]
    Connect(String),
}

/// How a frame should be delivered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Delivery {
    /// Must arrive (in per-stream order after reassembly).
    Reliable,
    /// May be dropped if it cannot be delivered within `max_age`.
    Realtime { max_age: Duration },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkInfo {
    /// `"iroh"`, `"webrtc"`, `"memory"`.
    pub transport: &'static str,
    pub local_id: [u8; 32],
    /// Authenticated remote Ed25519 endpoint key.
    pub remote_id: [u8; 32],
    /// The AutoYou ALPN this link was opened for (pair or session).
    pub protocol: Vec<u8>,
    /// Keying material exported from the link's TLS/DTLS session.
    pub exporter: [u8; 32],
    pub initiator: bool,
    /// Human-readable path description (direct, relay, candidate pair).
    pub path: String,
    /// Key exchange the link's TLS/DTLS handshake negotiated, such as
    /// `"X25519MLKEM768"` (post-quantum) or `"x25519"`; `None` without one.
    pub key_exchange: Option<&'static str>,
}

#[async_trait]
pub trait Link: Send + Sync + 'static {
    fn info(&self) -> &LinkInfo;
    async fn send(&self, frame: Frame, delivery: Delivery) -> Result<(), LinkError>;
    /// Next inbound frame. Only one task reads a link.
    async fn recv(&self) -> Result<Frame, LinkError>;
    fn close(&self, code: u32, reason: &str);
    /// Resolves once the link is closed by either side.
    async fn closed(&self) -> String;
}

pub type SharedLink = Arc<dyn Link>;

/// Accepts inbound links (the host side of a transport).
#[async_trait]
pub trait LinkAcceptor: Send + Sync + 'static {
    async fn accept(&self) -> Option<SharedLink>;
}

/// Dials a host from the routing text in a ticket (the client side).
#[async_trait]
pub trait LinkConnector: Send + Sync + 'static {
    async fn connect(&self, route: &str, protocol: &[u8]) -> Result<SharedLink, LinkError>;
}

/// An in-process "network" of hosts reachable by their bare endpoint ticket.
#[derive(Default)]
pub struct MemoryNetwork {
    hosts: std::sync::Mutex<std::collections::HashMap<[u8; 32], mpsc::Sender<SharedLink>>>,
}

pub struct MemoryAcceptor {
    rx: Mutex<mpsc::Receiver<SharedLink>>,
}

pub struct MemoryConnector {
    network: Arc<MemoryNetwork>,
    local_id: [u8; 32],
}

impl MemoryNetwork {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Register a host; returns its acceptor and the route text for tickets.
    pub fn listen(self: &Arc<Self>, id: [u8; 32]) -> (MemoryAcceptor, String) {
        let (tx, rx) = mpsc::channel(64);
        self.hosts.lock().unwrap_or_else(|p| p.into_inner()).insert(id, tx);
        let route = autoyou_connect_wire::identity::bare_ticket(&id).unwrap_or_default();
        (MemoryAcceptor { rx: Mutex::new(rx) }, route)
    }

    pub fn connector(self: &Arc<Self>, local_id: [u8; 32]) -> MemoryConnector {
        MemoryConnector { network: self.clone(), local_id }
    }
}

#[async_trait]
impl LinkAcceptor for MemoryAcceptor {
    async fn accept(&self) -> Option<SharedLink> {
        self.rx.lock().await.recv().await
    }
}

#[async_trait]
impl LinkConnector for MemoryConnector {
    async fn connect(&self, route: &str, protocol: &[u8]) -> Result<SharedLink, LinkError> {
        let id = autoyou_connect_wire::identity::ticket_endpoint(route).map_err(|e| LinkError::Connect(e.to_string()))?;
        let host = self.network.hosts.lock().unwrap_or_else(|p| p.into_inner()).get(&id).cloned();
        let host = host.ok_or_else(|| LinkError::Connect("no such host".into()))?;
        let mut exporter = [0u8; 32];
        for (index, byte) in exporter.iter_mut().enumerate() {
            *byte = (index as u8) ^ self.local_id[index] ^ id[index] ^ 0x5a;
        }
        let (initiator, acceptor) = memory_pair(self.local_id, id, protocol, exporter);
        host.send(acceptor).await.map_err(|_| LinkError::Connect("host stopped".into()))?;
        Ok(initiator)
    }
}

/// An in-process link pair, for tests and same-process embedding.
pub struct MemoryLink {
    info: LinkInfo,
    tx: mpsc::Sender<Frame>,
    rx: Mutex<mpsc::Receiver<Frame>>,
    closed_tx: Arc<watch::Sender<Option<String>>>,
}

pub fn memory_pair(
    initiator_id: [u8; 32],
    acceptor_id: [u8; 32],
    protocol: &[u8],
    exporter: [u8; 32],
) -> (Arc<MemoryLink>, Arc<MemoryLink>) {
    let (a_tx, a_rx) = mpsc::channel(1024);
    let (b_tx, b_rx) = mpsc::channel(1024);
    let closed = Arc::new(watch::channel(None).0);
    let info = |local, remote, initiator| LinkInfo {
        transport: "memory",
        local_id: local,
        remote_id: remote,
        protocol: protocol.to_vec(),
        exporter,
        initiator,
        path: "memory".into(),
        key_exchange: None,
    };
    (
        Arc::new(MemoryLink {
            info: info(initiator_id, acceptor_id, true),
            tx: b_tx,
            rx: Mutex::new(a_rx),
            closed_tx: closed.clone(),
        }),
        Arc::new(MemoryLink { info: info(acceptor_id, initiator_id, false), tx: a_tx, rx: Mutex::new(b_rx), closed_tx: closed }),
    )
}

#[async_trait]
impl Link for MemoryLink {
    fn info(&self) -> &LinkInfo {
        &self.info
    }

    async fn send(&self, frame: Frame, _delivery: Delivery) -> Result<(), LinkError> {
        if let Some(reason) = self.closed_tx.borrow().clone() {
            return Err(LinkError::Closed(reason));
        }
        self.tx.send(frame).await.map_err(|_| LinkError::Closed("peer dropped".into()))
    }

    async fn recv(&self) -> Result<Frame, LinkError> {
        // Frames sent before a close are still delivered, like data already
        // acknowledged on a QUIC stream.
        let mut closed = self.closed_tx.subscribe();
        let mut rx = self.rx.lock().await;
        if let Ok(frame) = rx.try_recv() {
            return Ok(frame);
        }
        if let Some(reason) = closed.borrow().clone() {
            return Err(LinkError::Closed(reason));
        }
        tokio::select! {
            frame = rx.recv() => frame.ok_or_else(|| LinkError::Closed("peer dropped".into())),
            _ = closed.changed() => match rx.try_recv() {
                Ok(frame) => Ok(frame),
                Err(_) => Err(LinkError::Closed(closed.borrow().clone().unwrap_or_default())),
            },
        }
    }

    fn close(&self, _code: u32, reason: &str) {
        self.closed_tx.send_if_modified(|state| {
            if state.is_none() {
                *state = Some(reason.to_string());
                true
            } else {
                false
            }
        });
    }

    async fn closed(&self) -> String {
        let mut closed = self.closed_tx.subscribe();
        loop {
            if let Some(reason) = closed.borrow().clone() {
                return reason;
            }
            if closed.changed().await.is_err() {
                return "dropped".into();
            }
        }
    }
}
