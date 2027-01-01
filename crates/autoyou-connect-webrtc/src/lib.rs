// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AutoYou Connect over pure-Rust WebRTC data channels with DTLS 1.3 (`str0m` + `dimpl`).
//!
//! Signaling is exactly two messages (a complete, non-trickle offer and
//! answer) and never needs a signaling server. They travel however suits the
//! deployment:
//!
//! * inside an existing Connect session over Iroh/QUIC ([`upgrade_offer`] /
//!   [`upgrade_answer`]) — "WebRTC with two messages";
//! * over Telegram Link, Auto Pair, Local Pair, Cloud Pair, or Bluetooth Pair;
//! * by QR code or copy/paste between two devices;
//! * to the host's own HTTP endpoint (a browser reaching a host on its LAN).
//!
//! Transport security: negotiates **DTLS 1.3 (RFC 9147)** by default via pure-Rust
//! `dimpl` (`DtlsPolicy::AutoPrefer13`), falling back to DTLS 1.2 only when interoperating
//! with a legacy DTLS 1.2 peer, or enforcing DTLS 1.3 strictly via `DtlsPolicy::Require13`.
//!
//! Authentication does not trust the signaling path. Both peers derive a
//! binding from the DTLS fingerprints in the offer *and* answer they hold,
//! and each signs it with its Ed25519 endpoint key
//! ([`autoyou_connect_wire::auth::LinkIdentify`]). A tampered SDP changes the
//! binding and the signatures fail; the endpoint key a ticket names is then
//! pinned exactly as on Iroh. The binding stands in for the TLS exporter in
//! the enrollment transcript.
//!
//! Channels: `autoyou` (ordered, reliable) carries every frame, fragmented
//! into 16 KiB messages for browser interoperability; `autoyou-media`
//! (unordered, no retransmits) carries media and input frames.

pub mod crypto;
pub mod ice;
pub mod media;
pub mod rtc_peer;

pub use crypto::{DtlsKeyExchange, DtlsNegotiated, DtlsPolicy};
pub use ice::IceServerSpec;
pub use rtc_peer::{DataChannelSpec, RtcChannel, RtcMessage, RtcPeer, RtcPeerConfig};

use async_trait::async_trait;
use autoyou_connect_core::{ConnectStream, Delivery, IncomingStream, Link, LinkError, LinkInfo, Session};
use autoyou_connect_wire::{
    Frame, HEADER_BYTES, Lane, PAIR_ALPN, SESSION_ALPN,
    auth::{LINK_IDENTIFY_KIND, LinkIdentify, b64, unb64},
    endpoint_bytes, endpoint_string,
    identity::{public_key, sign, verify},
    media::{MAX_VIDEO_FRAME_BYTES, MEDIA_HEADER_BYTES},
};
use bytes::BytesMut;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, watch};
use zeroize::Zeroizing;

const RELIABLE_LABEL: &str = "autoyou";
const MEDIA_LABEL: &str = "autoyou-media";
const FRAGMENT_BYTES: usize = 16 * 1024 - 16;
const MAX_FRAME_BYTES: usize = HEADER_BYTES + MEDIA_HEADER_BYTES + MAX_VIDEO_FRAME_BYTES;
const MAX_SDP_BYTES: usize = 256 * 1024;
/// Bytes a peer may hold in this host, assembled or not, until the application reads them.
const MAX_INBOUND_BYTES: usize = 32 * 1024 * 1024;
const OPEN_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, thiserror::Error)]
pub enum WebRtcError {
    #[error("webrtc: {0}")]
    Engine(String),
    #[error("invalid session description")]
    InvalidSdp,
    #[error("timed out: {0}")]
    Timeout(&'static str),
    #[error("peer identity proof failed")]
    Identity,
}

fn engine<E: std::fmt::Display>(error: E) -> WebRtcError {
    WebRtcError::Engine(error.to_string())
}

/// ICE and DTLS configuration. Without ICE servers only host candidates are used
/// (LAN, VPN, same machine) and nothing but the two peers is contacted.
#[derive(Debug, Clone)]
pub struct WebRtcConfig {
    /// `stun:`/`turn:` URLs, only if you choose to use them.
    pub ice_servers: Vec<String>,
    pub ice_profile: Option<std::path::PathBuf>,
    pub udp_addrs: Vec<String>,
    /// DTLS version policy (defaults to `AutoPrefer13` — DTLS 1.3 preferred with 1.2 fallback).
    pub dtls_policy: DtlsPolicy,
}

impl Default for WebRtcConfig {
    fn default() -> Self {
        Self {
            ice_servers: Vec::new(),
            ice_profile: None,
            udp_addrs: vec!["0.0.0.0:0".into()],
            dtls_policy: DtlsPolicy::AutoPrefer13,
        }
    }
}

impl WebRtcConfig {
    pub fn loopback() -> Self {
        Self {
            ice_servers: Vec::new(),
            ice_profile: None,
            udp_addrs: vec!["127.0.0.1:0".into()],
            dtls_policy: DtlsPolicy::AutoPrefer13,
        }
    }

    pub fn to_peer_config(&self) -> RtcPeerConfig {
        let ice_servers = if self.ice_servers.is_empty() {
            Vec::new()
        } else {
            vec![IceServerSpec { urls: self.ice_servers.clone(), username: String::new(), credential: String::new() }]
        };
        RtcPeerConfig {
            ice_servers,
            local_ice: true,
            ice_profile: self.ice_profile.clone(),
            udp_addrs: self.udp_addrs.clone(),
            dtls_policy: self.dtls_policy,
        }
    }
}

fn check_sdp(sdp: &str) -> Result<(), WebRtcError> {
    if sdp.is_empty() || sdp.len() > MAX_SDP_BYTES || fingerprints(sdp).is_empty() {
        return Err(WebRtcError::InvalidSdp);
    }
    Ok(())
}

/// Sorted DTLS fingerprints (`a=fingerprint:` values) of a description.
pub fn fingerprints(sdp: &str) -> Vec<String> {
    let mut values: Vec<String> = sdp
        .lines()
        .filter_map(|line| line.trim().strip_prefix("a=fingerprint:"))
        .map(|value| value.trim().to_ascii_lowercase())
        .collect();
    values.sort();
    values.dedup();
    values
}

/// The value both peers sign: it changes if either description is altered.
pub fn link_binding(offer_sdp: &str, answer_sdp: &str) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"AutoYou Connect WebRTC binding v1\0");
    for side in [fingerprints(offer_sdp), fingerprints(answer_sdp)] {
        let joined = side.join("\n");
        digest.update((joined.len() as u64).to_be_bytes());
        digest.update(joined.as_bytes());
    }
    digest.finalize().into()
}

/// The JSON form exchanged by QR code, copy/paste, HTTP or in-band.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signal {
    #[serde(rename = "type")]
    pub kind: String,
    pub sdp: String,
}

/// The offering side, holding its channels until the answer arrives.
pub struct Offer {
    peer: Arc<RtcPeer>,
    reliable: RtcChannel,
    media: RtcChannel,
    sdp: String,
}

impl Offer {
    pub async fn create(config: &WebRtcConfig) -> Result<Self, WebRtcError> {
        let specs = [DataChannelSpec::reliable(RELIABLE_LABEL), DataChannelSpec::unordered_unreliable(MEDIA_LABEL, 0)];
        let (peer, sdp) = RtcPeer::create_offer(&config.to_peer_config(), &specs).await.map_err(engine)?;
        check_sdp(&sdp)?;
        let peer = Arc::new(peer);
        let reliable = peer.channel_by_label(RELIABLE_LABEL).await.ok_or_else(|| engine("missing reliable channel"))?;
        let media = peer.channel_by_label(MEDIA_LABEL).await.ok_or_else(|| engine("missing media channel"))?;
        Ok(Self { peer, reliable, media, sdp })
    }

    pub fn sdp(&self) -> &str {
        &self.sdp
    }

    pub fn signal(&self) -> Signal {
        Signal { kind: "offer".into(), sdp: self.sdp.clone() }
    }

    /// Apply the answer and prove identities. `expected_remote` pins the
    /// host key from a ticket; `protocol` is `PAIR_ALPN` or `SESSION_ALPN`.
    pub async fn connect(
        self,
        answer_sdp: &str,
        seed: &[u8; 32],
        expected_remote: Option<[u8; 32]>,
        protocol: &[u8],
    ) -> Result<WebRtcLink, WebRtcError> {
        check_sdp(answer_sdp)?;
        self.peer.accept_answer(answer_sdp).await.map_err(engine)?;
        let binding = link_binding(&self.sdp, answer_sdp);
        tokio::time::timeout(OPEN_TIMEOUT, self.reliable.wait_open())
            .await
            .map_err(|_| WebRtcError::Timeout("data channel open"))?
            .map_err(engine)?;
        let _ = tokio::time::timeout(Duration::from_secs(5), self.media.wait_open()).await;

        let name = if protocol == PAIR_ALPN { "pair" } else { "session" };
        let local_id = public_key(seed);
        self.reliable.send_text(&identify(seed, &binding, true, name)?).await.map_err(engine)?;
        let theirs = recv_identify(&self.reliable).await?;
        let remote_id = check_identify(&theirs, &binding, false, Some(name))?;
        if expected_remote.is_some_and(|expected| expected != remote_id) {
            return Err(WebRtcError::Identity);
        }
        let path = self.peer.dtls_version().map(DtlsNegotiated::path_label).unwrap_or("webrtc/dtls").to_string();
        let key_exchange = self.peer.dtls_key_exchange().map(DtlsKeyExchange::as_str);
        Ok(WebRtcLink::new(
            self.peer,
            self.reliable,
            self.media,
            LinkInfo {
                transport: "webrtc",
                local_id,
                remote_id,
                protocol: protocol.to_vec(),
                exporter: binding,
                initiator: true,
                path,
                key_exchange,
            },
        ))
    }
}

/// The answering side: build the answer, then wait for the channels.
pub struct Answer {
    peer: Arc<RtcPeer>,
    offer_sdp: String,
    sdp: String,
    seed: Zeroizing<[u8; 32]>,
}

impl Answer {
    pub async fn create(config: &WebRtcConfig, offer_sdp: &str, seed: &[u8; 32]) -> Result<Self, WebRtcError> {
        check_sdp(offer_sdp)?;
        let (peer, sdp) = RtcPeer::accept_offer(&config.to_peer_config(), offer_sdp).await.map_err(engine)?;
        check_sdp(&sdp)?;
        Ok(Self { peer: Arc::new(peer), offer_sdp: offer_sdp.to_string(), sdp, seed: Zeroizing::new(*seed) })
    }

    pub fn sdp(&self) -> &str {
        &self.sdp
    }

    pub fn signal(&self) -> Signal {
        Signal { kind: "answer".into(), sdp: self.sdp.clone() }
    }

    pub async fn connect(self) -> Result<WebRtcLink, WebRtcError> {
        let binding = link_binding(&self.offer_sdp, &self.sdp);
        let mut reliable = None;
        let mut media = None;
        tokio::time::timeout(OPEN_TIMEOUT, async {
            while reliable.is_none() || media.is_none() {
                let Some(channel) = self.peer.next_incoming_channel().await else { break };
                match channel.label() {
                    RELIABLE_LABEL => reliable = Some(channel),
                    MEDIA_LABEL => media = Some(channel),
                    _ => {}
                }
            }
        })
        .await
        .map_err(|_| WebRtcError::Timeout("data channels"))?;
        let (reliable, media) = reliable.zip(media).ok_or(WebRtcError::Timeout("data channels"))?;
        let theirs = recv_identify(&reliable).await?;
        let remote_id = check_identify(&theirs, &binding, true, None)?;
        reliable.send_text(&identify(&self.seed, &binding, false, &theirs.protocol)?).await.map_err(engine)?;
        let local_id = public_key(&self.seed);
        let path = self.peer.dtls_version().map(DtlsNegotiated::path_label).unwrap_or("webrtc/dtls").to_string();
        let key_exchange = self.peer.dtls_key_exchange().map(DtlsKeyExchange::as_str);
        Ok(WebRtcLink::new(
            self.peer,
            reliable,
            media,
            LinkInfo {
                transport: "webrtc",
                local_id,
                remote_id,
                protocol: theirs.alpn().to_vec(),
                exporter: binding,
                initiator: false,
                path,
                key_exchange,
            },
        ))
    }
}

async fn recv_identify(channel: &RtcChannel) -> Result<LinkIdentify, WebRtcError> {
    let msg = tokio::time::timeout(OPEN_TIMEOUT, channel.recv())
        .await
        .map_err(|_| WebRtcError::Timeout("peer identity"))?
        .ok_or(WebRtcError::Identity)?;
    if !msg.is_string || msg.data.len() > 4096 {
        return Err(WebRtcError::Identity);
    }
    serde_json::from_slice(&msg.data).map_err(|_| WebRtcError::Identity)
}

fn identify(seed: &[u8; 32], binding: &[u8; 32], initiator: bool, protocol: &str) -> Result<String, WebRtcError> {
    let message = LinkIdentify {
        version: 1,
        kind: LINK_IDENTIFY_KIND.into(),
        endpoint_id: endpoint_string(&public_key(seed)).map_err(|_| WebRtcError::Identity)?,
        protocol: protocol.into(),
        initiator,
        signature: b64(&sign(seed, &LinkIdentify::signed_message(binding, initiator, protocol))),
    };
    serde_json::to_string(&message).map_err(|_| WebRtcError::Identity)
}

fn check_identify(
    theirs: &LinkIdentify,
    binding: &[u8; 32],
    initiator: bool,
    protocol: Option<&str>,
) -> Result<[u8; 32], WebRtcError> {
    theirs.validate().map_err(|_| WebRtcError::Identity)?;
    let remote = endpoint_bytes(&theirs.endpoint_id).map_err(|_| WebRtcError::Identity)?;
    let signature = unb64(&theirs.signature).map_err(|_| WebRtcError::Identity)?;
    if theirs.initiator != initiator
        || protocol.is_some_and(|expected| expected != theirs.protocol)
        || !verify(&remote, &LinkIdentify::signed_message(binding, initiator, &theirs.protocol), &signature)
    {
        return Err(WebRtcError::Identity);
    }
    Ok(remote)
}

/// An authenticated WebRTC link carrying AutoYou frames over pure-Rust DTLS 1.3.
pub struct WebRtcLink {
    peer: Arc<RtcPeer>,
    reliable: RtcChannel,
    media: RtcChannel,
    info: LinkInfo,
    inbound: Mutex<mpsc::Receiver<(Frame, OwnedSemaphorePermit)>>,
    /// Closing stops admission. Queued frames keep their permits until received or dropped.
    budget: Arc<Semaphore>,
    send_lock: Mutex<()>,
    media_counter: AtomicU32,
    closed: watch::Receiver<Option<String>>,
    closed_tx: Arc<watch::Sender<Option<String>>>,
}

impl WebRtcLink {
    fn new(peer: Arc<RtcPeer>, reliable: RtcChannel, media: RtcChannel, info: LinkInfo) -> Self {
        let (tx, rx) = mpsc::channel(1024);
        let closed_tx = Arc::new(watch::channel(None).0);
        let closed = closed_tx.subscribe();
        let budget = Arc::new(Semaphore::new(MAX_INBOUND_BYTES));
        tokio::spawn(reassemble_reliable(reliable.clone(), tx.clone(), closed_tx.clone(), budget.clone()));
        tokio::spawn(reassemble_media(media.clone(), tx, budget.clone(), closed_tx.subscribe()));
        let mut state = peer.closed_watch();
        let watcher = closed_tx.clone();
        let inbound_budget = budget.clone();
        tokio::spawn(async move {
            loop {
                if let Some(reason) = state.borrow().clone() {
                    close_inbound(&watcher, &inbound_budget, reason);
                    return;
                }
                if state.changed().await.is_err() {
                    close_inbound(&watcher, &inbound_budget, "webrtc peer stopped".into());
                    return;
                }
            }
        });
        Self {
            peer,
            reliable,
            media,
            info,
            inbound: Mutex::new(rx),
            budget,
            send_lock: Mutex::new(()),
            media_counter: AtomicU32::new(0),
            closed,
            closed_tx,
        }
    }

    pub fn dtls_version(&self) -> Option<DtlsNegotiated> {
        self.peer.dtls_version()
    }

    /// Key exchange group the DTLS handshake agreed.
    pub fn dtls_key_exchange(&self) -> Option<DtlsKeyExchange> {
        self.peer.dtls_key_exchange()
    }
}

/// The peer driver, reliable reader and local caller can all notice the same shutdown.
/// Fence new fragment charges before publishing the first reason, without draining the queue.
fn close_inbound(closed: &watch::Sender<Option<String>>, budget: &Semaphore, reason: String) {
    closed.send_if_modified(|state| {
        if state.is_some() {
            return false;
        }
        budget.close();
        *state = Some(reason);
        true
    });
}

/// Charge `bytes` to the link's inbound budget, adding to the permit a partial frame already holds.
fn charge(budget: &Arc<Semaphore>, held: &mut Option<OwnedSemaphorePermit>, bytes: usize) -> bool {
    let Ok(count) = u32::try_from(bytes) else { return false };
    let Ok(permit) = budget.clone().try_acquire_many_owned(count) else { return false };
    match held {
        Some(existing) => existing.merge(permit),
        None => *held = Some(permit),
    }
    true
}

async fn reassemble_reliable(
    channel: RtcChannel,
    tx: mpsc::Sender<(Frame, OwnedSemaphorePermit)>,
    closed: Arc<watch::Sender<Option<String>>>,
    budget: Arc<Semaphore>,
) {
    let mut buffer: Vec<u8> = Vec::new();
    // Dropping this (link closed, task ended) returns an unfinished frame's bytes to the budget.
    let mut held: Option<OwnedSemaphorePermit> = None;
    let mut stopping = closed.subscribe();
    let reason = loop {
        if stopping.borrow().is_some() {
            break "link closed".to_string();
        }
        let msg = tokio::select! {
            biased;
            _ = stopping.changed() => break "link closed".to_string(),
            msg = channel.recv() => msg,
        };
        let Some(msg) = msg else { break "data channel closed".to_string() };
        if msg.is_string || msg.data.is_empty() {
            break "unexpected text message".into();
        }
        // The sender tags each fragment 1 (more follow) or 0 (last) and never exceeds FRAGMENT_BYTES.
        let more = match msg.data[0] {
            0 => false,
            1 => true,
            _ => break "unknown fragment tag".into(),
        };
        let piece = &msg.data[1..];
        if piece.len() > FRAGMENT_BYTES {
            break "fragment too large".into();
        }
        if buffer.len() + piece.len() > MAX_FRAME_BYTES {
            break "frame too large".into();
        }
        if !charge(&budget, &mut held, piece.len()) {
            break "inbound budget exceeded".into();
        }
        buffer.extend_from_slice(piece);
        if more {
            continue;
        }
        let permit = match held.take() {
            Some(permit) => permit,
            None => match budget.clone().try_acquire_many_owned(0) {
                Ok(permit) => permit,
                Err(_) => break "link dropped".into(),
            },
        };
        match Frame::decode(&buffer) {
            Ok(frame) => {
                let sent = tokio::select! {
                    biased;
                    _ = stopping.changed() => break "link closed".into(),
                    result = tx.send((frame, permit)) => result,
                };
                if sent.is_err() {
                    break "link dropped".into();
                }
            }
            Err(error) => break error.to_string(),
        }
        buffer.clear();
    };
    close_inbound(&closed, &budget, reason);
}

/// Fragment count, the fragments received so far, and their share of the inbound budget.
type Partial = (u16, Vec<Option<Vec<u8>>>, Option<OwnedSemaphorePermit>);

async fn reassemble_media(
    channel: RtcChannel,
    tx: mpsc::Sender<(Frame, OwnedSemaphorePermit)>,
    budget: Arc<Semaphore>,
    mut stopping: watch::Receiver<Option<String>>,
) {
    // Fragment header: frame number (u32), index (u16), count (u16).
    let mut partial: HashMap<u32, Partial> = HashMap::new();
    loop {
        if stopping.borrow().is_some() || budget.is_closed() {
            break;
        }
        let msg = tokio::select! {
            biased;
            _ = stopping.changed() => break,
            msg = channel.recv() => msg,
        };
        let Some(msg) = msg else { break };
        if msg.is_string || msg.data.len() < 8 {
            continue;
        }
        let data = &msg.data;
        let number = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let index = u16::from_be_bytes([data[4], data[5]]);
        let count = u16::from_be_bytes([data[6], data[7]]);
        if count == 0 || index >= count || usize::from(count) * FRAGMENT_BYTES > MAX_FRAME_BYTES + FRAGMENT_BYTES {
            continue;
        }
        if partial.len() > 8 {
            let newest = partial.keys().max().copied().unwrap_or(number);
            partial.retain(|n, _| newest.wrapping_sub(*n) < 4);
        }
        let entry = partial.entry(number).or_insert_with(|| (count, vec![None; usize::from(count)], None));
        if entry.0 != count || entry.1[usize::from(index)].is_some() || data.len() - 8 > FRAGMENT_BYTES {
            continue;
        }
        // Media is lossy: a fragment past the budget is dropped, not the link.
        if !charge(&budget, &mut entry.2, data.len() - 8) {
            continue;
        }
        entry.1[usize::from(index)] = Some(data[8..].to_vec());
        if entry.1.iter().all(Option::is_some) {
            let Some((_, parts, permit)) = partial.remove(&number) else { continue };
            let bytes: Vec<u8> = parts.into_iter().flatten().flatten().collect();
            if let (Ok(frame), Some(permit)) = (Frame::decode(&bytes), permit) {
                let _ = tx.try_send((frame, permit));
            }
        }
    }
}

#[async_trait]
impl Link for WebRtcLink {
    fn info(&self) -> &LinkInfo {
        &self.info
    }

    async fn send(&self, frame: Frame, delivery: Delivery) -> Result<(), LinkError> {
        if let Some(reason) = self.closed.borrow().clone() {
            return Err(LinkError::Closed(reason));
        }
        let header = frame.header().encode().map_err(|_| LinkError::Send)?;
        let total_len = HEADER_BYTES + frame.payload.len();
        let copy_slice = |dst: &mut BytesMut, start: usize, end: usize| {
            if start < HEADER_BYTES {
                let h_end = end.min(HEADER_BYTES);
                dst.extend_from_slice(&header[start..h_end]);
            }
            if end > HEADER_BYTES {
                let p_start = start.saturating_sub(HEADER_BYTES);
                let p_end = end - HEADER_BYTES;
                dst.extend_from_slice(&frame.payload[p_start..p_end]);
            }
        };

        if frame.lane == Lane::Media || frame.lane == Lane::Input {
            let number = self.media_counter.fetch_add(1, Ordering::Relaxed);
            let chunk_count = total_len.div_ceil(FRAGMENT_BYTES).max(1);
            let count = u16::try_from(chunk_count).map_err(|_| LinkError::Send)?;
            let write = async {
                for index in 0..chunk_count {
                    let start = index * FRAGMENT_BYTES;
                    let end = (start + FRAGMENT_BYTES).min(total_len);
                    let mut message = BytesMut::with_capacity(8 + (end - start));
                    message.extend_from_slice(&number.to_be_bytes());
                    message.extend_from_slice(&(index as u16).to_be_bytes());
                    message.extend_from_slice(&count.to_be_bytes());
                    copy_slice(&mut message, start, end);
                    self.media.send_binary(&message).await.map_err(|_| LinkError::Send)?;
                }
                Ok::<(), LinkError>(())
            };
            return match delivery {
                Delivery::Realtime { max_age } => tokio::time::timeout(max_age, write).await.map_err(|_| LinkError::Expired)?,
                Delivery::Reliable => write.await,
            };
        }
        let _guard = self.send_lock.lock().await;
        let chunk_count = total_len.div_ceil(FRAGMENT_BYTES).max(1);
        for index in 0..chunk_count {
            let start = index * FRAGMENT_BYTES;
            let end = (start + FRAGMENT_BYTES).min(total_len);
            let more = u8::from(index + 1 < chunk_count);
            let mut message = BytesMut::with_capacity(1 + (end - start));
            message.extend_from_slice(&[more]);
            copy_slice(&mut message, start, end);
            self.reliable.send_binary(&message).await.map_err(LinkError::Closed)?;
        }
        Ok(())
    }

    async fn recv(&self) -> Result<Frame, LinkError> {
        let mut inbound = self.inbound.lock().await;
        // The frame's permit drops here: the application now holds the bytes, not this link.
        if let Ok((frame, _permit)) = inbound.try_recv() {
            return Ok(frame);
        }
        let mut closed = self.closed.clone();
        if let Some(reason) = closed.borrow().clone() {
            return Err(LinkError::Closed(reason));
        }
        tokio::select! {
            frame = inbound.recv() => frame.map(|(frame, _permit)| frame).ok_or_else(|| {
                LinkError::Closed(closed.borrow().clone().unwrap_or_else(|| "webrtc link closed".into()))
            }),
            _ = closed.changed() => match inbound.try_recv() {
                Ok((frame, _permit)) => Ok(frame),
                Err(_) => Err(LinkError::Closed(closed.borrow().clone().unwrap_or_default())),
            },
        }
    }

    fn close(&self, _code: u32, reason: &str) {
        close_inbound(&self.closed_tx, &self.budget, reason.to_string());
        self.peer.close();
    }

    async fn closed(&self) -> String {
        let mut closed = self.closed.clone();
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

/// Stream metadata for in-band WebRTC signaling over an existing session.
pub fn signal_metadata() -> serde_json::Value {
    serde_json::json!({ "kind": "webrtc-signal" })
}

async fn write_signal(stream: &mut ConnectStream, signal: &Signal) -> Result<(), WebRtcError> {
    let mut line = serde_json::to_vec(signal).map_err(engine)?;
    line.push(b'\n');
    stream.write_all(&line).await.map_err(engine)?;
    stream.flush().await.map_err(engine)
}

async fn read_signal(reader: &mut BufReader<ConnectStream>, kind: &str) -> Result<Signal, WebRtcError> {
    let mut line = String::new();
    let mut limited = reader.take((MAX_SDP_BYTES + 1) as u64);
    tokio::time::timeout(Duration::from_secs(30), limited.read_line(&mut line))
        .await
        .map_err(|_| WebRtcError::Timeout("signal"))?
        .map_err(engine)?;
    if line.is_empty() || line.len() > MAX_SDP_BYTES {
        return Err(WebRtcError::InvalidSdp);
    }
    let signal: Signal = serde_json::from_str(line.trim()).map_err(|_| WebRtcError::InvalidSdp)?;
    if signal.kind != kind {
        return Err(WebRtcError::InvalidSdp);
    }
    Ok(signal)
}

/// Offer a WebRTC DTLS 1.3 link to the peer of an existing session.
pub async fn upgrade_offer(session: &Session, config: &WebRtcConfig, seed: &[u8; 32]) -> Result<WebRtcLink, WebRtcError> {
    let remote = endpoint_bytes(session.remote_id()).map_err(|_| WebRtcError::Identity)?;
    let stream = session.open_stream(Lane::Application, signal_metadata()).await.map_err(engine)?;
    let offer = Offer::create(config).await?;
    let mut reader = BufReader::new(stream);
    write_signal(reader.get_mut(), &offer.signal()).await?;
    let answer = read_signal(&mut reader, "answer").await?;
    offer.connect(&answer.sdp, seed, Some(remote), SESSION_ALPN).await
}

/// Answer an in-band WebRTC DTLS 1.3 offer received as an incoming stream.
pub async fn upgrade_answer(incoming: IncomingStream, config: &WebRtcConfig, seed: &[u8; 32]) -> Result<WebRtcLink, WebRtcError> {
    let remote = endpoint_bytes(incoming.session().remote_id()).map_err(|_| WebRtcError::Identity)?;
    let stream = incoming.accept(serde_json::json!({"ok": true})).await.map_err(engine)?;
    let mut reader = BufReader::new(stream);
    let offer = read_signal(&mut reader, "offer").await?;
    let answer = Answer::create(config, &offer.sdp, seed).await?;
    write_signal(reader.get_mut(), &answer.signal()).await?;
    let link = answer.connect().await?;
    if link.info.remote_id != remote {
        link.close(1, "unexpected peer");
        return Err(WebRtcError::Identity);
    }
    Ok(link)
}

#[cfg(test)]
#[path = "bounds_tests.rs"]
mod bounds_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_depends_on_both_fingerprints() {
        let offer = "v=0\r\na=fingerprint:sha-256 AA:BB\r\n";
        let answer = "v=0\r\na=fingerprint:sha-256 CC:DD\r\n";
        let base = link_binding(offer, answer);
        assert_eq!(base, link_binding("a=fingerprint:sha-256 aa:bb", answer));
        assert_ne!(base, link_binding(answer, offer));
        assert_ne!(base, link_binding(offer, "a=fingerprint:sha-256 CC:DE"));
        assert!(check_sdp("v=0").is_err());
    }
}
