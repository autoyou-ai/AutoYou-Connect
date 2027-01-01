// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Async Tokio driver around `str0m::Rtc` with pure-Rust `dimpl` DTLS 1.3,
//! multi-channel SCTP backpressure queueing, STUN/TURN ICE gathering, and
//! trickle ICE support.

use crate::crypto::{
    DtlsKeyExchange, DtlsNegotiated, DtlsPolicy, DtlsSlot, DtlsVersionTracker, crypto_provider, generate_dtls_certificate,
};
use crate::ice::{IceServerSpec, TurnAllocation, local_host_ips, stun_discover_srflx_with_policy};
use crate::media::{BweKind, Codec, KeyframeRequestKind, MediaData, MediaTrack, MediaTrackSpec, Mid, PayloadParams, Pt};
use autoyou_connect_wire::media::{MAX_AUDIO_FRAME_BYTES, MAX_VIDEO_FRAME_BYTES};
use bytes::Bytes;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use str0m::change::{SdpAnswer, SdpOffer, SdpPendingOffer};
use str0m::channel::{ChannelConfig, ChannelId, Reliability};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, IceConnectionState, Input, Output, Rtc, RtcConfig};
use str0m_proto::crypto::CryptoProvider;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch};

const STUN_PROBE_TIMEOUT: Duration = Duration::from_millis(1200);
const TURN_ALLOC_TIMEOUT: Duration = Duration::from_millis(2000);
const TURN_REFRESH_INTERVAL: Duration = Duration::from_secs(240);
/// Shared by the manual Peer Link signaling and transport deadlines.
pub const PEER_LINK_WAIT: Duration = Duration::from_secs(180);
/// Keep newly-created manual copy/paste WebRTC handshakes (Peer Link / Auto Pair)
/// alive long enough for a person to paste the answer back on the other device.
const HANDSHAKE_ICE_GRACE: Duration = Duration::from_secs(120);
/// Wait before tearing down an already-established peer on transient ICE disconnect
/// (for example when a phone briefly enters background mode or switches Wi-Fi/cellular).
const CONNECTED_ICE_DISCONNECT_GRACE: Duration = Duration::from_secs(180);

/// Configuration for a pure-Rust DTLS 1.3 WebRTC peer connection.
#[derive(Debug, Clone)]
pub struct RtcPeerConfig {
    pub ice_servers: Vec<IceServerSpec>,
    /// Apply the operator's private list only while gathering, never in signaling.
    pub local_ice: bool,
    pub ice_profile: Option<std::path::PathBuf>,
    pub udp_addrs: Vec<String>,
    pub dtls_policy: DtlsPolicy,
}

impl Default for RtcPeerConfig {
    fn default() -> Self {
        Self {
            ice_servers: Vec::new(),
            local_ice: false,
            ice_profile: None,
            udp_addrs: vec!["0.0.0.0:0".into()],
            dtls_policy: DtlsPolicy::AutoPrefer13,
        }
    }
}

impl RtcPeerConfig {
    pub fn loopback() -> Self {
        Self { udp_addrs: vec!["127.0.0.1:0".into()], ..Self::default() }
    }

    pub fn with_dtls_policy(mut self, policy: DtlsPolicy) -> Self {
        self.dtls_policy = policy;
        self
    }

    fn is_loopback_only(&self) -> bool {
        !self.udp_addrs.is_empty()
            && self
                .udp_addrs
                .iter()
                .all(|a| a.starts_with("127.0.0.1:") || a.starts_with("[::1]:") || a.starts_with("localhost:"))
    }
}

/// Specification for a DataChannel declared in an SDP offer.
#[derive(Debug, Clone)]
pub struct DataChannelSpec {
    pub label: String,
    pub ordered: bool,
    pub max_retransmits: Option<u16>,
}

impl DataChannelSpec {
    pub fn reliable(label: impl Into<String>) -> Self {
        Self { label: label.into(), ordered: true, max_retransmits: None }
    }

    pub fn unordered_unreliable(label: impl Into<String>, max_retransmits: u16) -> Self {
        Self { label: label.into(), ordered: false, max_retransmits: Some(max_retransmits) }
    }

    fn to_str0m(&self) -> ChannelConfig {
        ChannelConfig {
            label: self.label.clone(),
            ordered: self.ordered,
            reliability: match self.max_retransmits {
                Some(retransmits) => Reliability::MaxRetransmits { retransmits },
                None => Reliability::Reliable,
            },
            ..Default::default()
        }
    }
}

/// A single DataChannel message (text or binary).
#[derive(Debug, Clone)]
pub struct RtcMessage {
    pub is_string: bool,
    pub data: Bytes,
}

enum DriverCmd {
    AcceptAnswer {
        answer_sdp: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    AddRemoteCandidate {
        candidate: String,
    },
    Send {
        id: ChannelId,
        binary: bool,
        data: Vec<u8>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    MediaParameters {
        mid: Mid,
        reply: oneshot::Sender<Result<Vec<PayloadParams>, String>>,
    },
    SendMedia {
        mid: Mid,
        pt: Pt,
        timestamp: Duration,
        data: Vec<u8>,
        _permit: OwnedSemaphorePermit,
        reply: oneshot::Sender<Result<(), String>>,
    },
    RequestKeyframe {
        mid: Mid,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Close,
}

struct PendingWrite {
    binary: bool,
    data: Vec<u8>,
    reply: oneshot::Sender<Result<(), String>>,
}

type ChannelSenderTuple = (mpsc::Sender<RtcMessage>, watch::Sender<bool>, watch::Sender<bool>);
type ChannelSenderMap = HashMap<ChannelId, ChannelSenderTuple>;

struct ChannelState {
    label: String,
    rx: Mutex<mpsc::Receiver<RtcMessage>>,
    open_rx: watch::Receiver<bool>,
    closed_rx: watch::Receiver<bool>,
}

/// Handle to one WebRTC DataChannel on an [`RtcPeer`].
#[derive(Clone)]
pub struct RtcChannel {
    id: ChannelId,
    cmd_tx: mpsc::Sender<DriverCmd>,
    state: Arc<ChannelState>,
}

impl RtcChannel {
    pub fn label(&self) -> &str {
        &self.state.label
    }

    pub fn is_open(&self) -> bool {
        *self.state.open_rx.borrow() && !*self.state.closed_rx.borrow()
    }

    pub async fn wait_open(&self) -> Result<(), String> {
        let mut open = self.state.open_rx.clone();
        let mut closed = self.state.closed_rx.clone();
        loop {
            if *closed.borrow() {
                return Err("data channel closed before opening".into());
            }
            if *open.borrow() {
                return Ok(());
            }
            tokio::select! {
                res = open.changed() => {
                    if res.is_err() {
                        return Err("peer driver stopped".into());
                    }
                }
                res = closed.changed() => {
                    if res.is_err() || *closed.borrow() {
                        return Err("data channel closed".into());
                    }
                }
            }
        }
    }

    pub async fn send_text(&self, text: &str) -> Result<(), String> {
        self.send_raw(false, text.as_bytes().to_vec()).await
    }

    pub async fn send_binary(&self, data: &[u8]) -> Result<(), String> {
        self.send_raw(true, data.to_vec()).await
    }

    async fn send_raw(&self, binary: bool, data: Vec<u8>) -> Result<(), String> {
        if *self.state.closed_rx.borrow() {
            return Err("data channel closed".into());
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(DriverCmd::Send { id: self.id, binary, data, reply: tx })
            .await
            .map_err(|_| "peer driver stopped".to_string())?;
        rx.await.map_err(|_| "peer driver closed".to_string())?
    }

    pub async fn recv(&self) -> Option<RtcMessage> {
        let mut closed = self.state.closed_rx.clone();
        if *closed.borrow() {
            return None;
        }
        let mut receiver = self.state.rx.lock().await;
        tokio::select! {
            biased;
            _ = closed.changed() => None,
            message = receiver.recv() => message,
        }
    }
}

/// Live pure-Rust WebRTC peer connection powered by `str0m` + `dimpl` (DTLS 1.3).
pub struct RtcPeer {
    cmd_tx: mpsc::Sender<DriverCmd>,
    local_candidates: Vec<String>,
    channels: Arc<Mutex<HashMap<ChannelId, RtcChannel>>>,
    incoming_rx: Mutex<mpsc::Receiver<RtcChannel>>,
    connected_rx: watch::Receiver<bool>,
    closed_rx: watch::Receiver<Option<String>>,
    dtls_slot: Arc<DtlsSlot>,
    closed_flag: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
    media: MediaChannels,
}

struct MediaChannels {
    tracks: watch::Receiver<Vec<MediaTrack>>,
    keyframes: watch::Receiver<HashMap<Mid, u64>>,
    video_rx: Mutex<mpsc::Receiver<MediaData>>,
    audio_rx: Mutex<mpsc::Receiver<MediaData>>,
    send_slots: Arc<Semaphore>,
    bandwidth: watch::Receiver<Option<BweKind>>,
}

struct MediaSenders {
    tracks: watch::Sender<Vec<MediaTrack>>,
    keyframes: watch::Sender<HashMap<Mid, u64>>,
    video_tx: mpsc::Sender<MediaData>,
    audio_tx: mpsc::Sender<MediaData>,
    bandwidth: watch::Sender<Option<BweKind>>,
}

impl RtcPeer {
    /// Create an SDP Offer (declaring `channels`), gather local + STUN/TURN candidates,
    /// and start the background `str0m` DTLS 1.3 driver task.
    pub async fn create_offer(config: &RtcPeerConfig, channels: &[DataChannelSpec]) -> Result<(Self, String), String> {
        let (peer, sdp, _) = Self::create_offer_with_media(config, channels, &[]).await?;
        Ok((peer, sdp))
    }

    /// Declare native RTP tracks alongside optional data channels. The codec
    /// parameters are negotiated with the existing WebRTC SDP, not a new wire protocol.
    pub async fn create_offer_with_media(
        config: &RtcPeerConfig,
        channels: &[DataChannelSpec],
        tracks: &[MediaTrackSpec],
    ) -> Result<(Self, String, Vec<Mid>), String> {
        Self::offer(config, channels, tracks, crypto_provider()).await
    }

    /// Start the outgoing half of a manually exchanged Peer Link.
    pub async fn create_peer_link_offer(config: &RtcPeerConfig, channels: &[DataChannelSpec]) -> Result<(Self, String), String> {
        let (peer, sdp, _) = Self::offer(config, channels, &[], crate::crypto::peer_link_provider()).await?;
        Ok((peer, sdp))
    }

    async fn offer(
        config: &RtcPeerConfig,
        channels: &[DataChannelSpec],
        tracks: &[MediaTrackSpec],
        provider: Arc<CryptoProvider>,
    ) -> Result<(Self, String, Vec<Mid>), String> {
        if tracks.len() > 8 {
            return Err("Too many native media tracks".into());
        }
        let (mut rtc, socket, turn, local_candidates, tracker) = init_rtc(config, !tracks.is_empty(), provider).await?;
        let mut sdp_api = rtc.sdp_api();
        let mids: Vec<Mid> =
            tracks.iter().map(|track| sdp_api.add_media(track.kind, track.direction, None, None, None)).collect();
        let mut predeclared: Vec<(ChannelId, String)> = Vec::with_capacity(channels.len());
        for spec in channels {
            let cid = sdp_api.add_channel_with_config(spec.to_str0m());
            predeclared.push((cid, spec.label.clone()));
        }
        let (offer, pending) = sdp_api.apply().ok_or_else(|| "no channels or media added to offer".to_string())?;
        let sdp = offer.to_sdp_string();
        let peer = spawn_driver(rtc, socket, turn, local_candidates, tracker, Some((pending, mids.clone())), predeclared);
        Ok((peer, sdp, mids))
    }

    /// Accept a remote SDP Offer, generate the SDP Answer with local + STUN/TURN candidates,
    /// and start the background `str0m` DTLS 1.3 driver task.
    pub async fn accept_offer(config: &RtcPeerConfig, offer_sdp: &str) -> Result<(Self, String), String> {
        Self::answer(config, offer_sdp, crypto_provider()).await
    }

    /// Use the same manual reply window on the answering device.
    pub async fn accept_peer_link_offer(config: &RtcPeerConfig, offer_sdp: &str) -> Result<(Self, String), String> {
        Self::answer(config, offer_sdp, crate::crypto::peer_link_provider()).await
    }

    async fn answer(config: &RtcPeerConfig, offer_sdp: &str, provider: Arc<CryptoProvider>) -> Result<(Self, String), String> {
        if offer_sdp.len() > 256 * 1024
            || offer_sdp.lines().filter(|line| line.starts_with("m=audio ") || line.starts_with("m=video ")).count() > 8
        {
            return Err("Remote media offer exceeds negotiation bounds".into());
        }
        let offer = SdpOffer::from_sdp_string(offer_sdp).map_err(|e| format!("invalid offer SDP: {e}"))?;
        let has_media = offer_sdp.lines().any(|line| line.starts_with("m=audio ") || line.starts_with("m=video "));
        let (mut rtc, socket, turn, local_candidates, tracker) = init_rtc(config, has_media, provider).await?;
        let answer = rtc.sdp_api().accept_offer(offer).map_err(|e| format!("accept_offer failed: {e}"))?;
        let sdp = answer.to_sdp_string();
        let peer = spawn_driver(rtc, socket, turn, local_candidates, tracker, None, Vec::new());
        Ok((peer, sdp))
    }

    /// Apply the remote SDP Answer to an offering peer.
    pub async fn accept_answer(&self, answer_sdp: &str) -> Result<(), String> {
        if answer_sdp.len() > 256 * 1024 {
            return Err("Remote media answer exceeds negotiation bounds".into());
        }
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(DriverCmd::AcceptAnswer { answer_sdp: answer_sdp.to_string(), reply: tx })
            .await
            .map_err(|_| "peer driver stopped".to_string())?;
        rx.await.map_err(|_| "peer driver closed".to_string())?
    }

    /// Feed a trickled remote ICE candidate line (with or without `a=` prefix).
    pub async fn add_remote_candidate(&self, candidate_sdp: &str) {
        let trimmed = candidate_sdp.trim();
        if trimmed.is_empty() {
            return;
        }
        let _ = self.cmd_tx.send(DriverCmd::AddRemoteCandidate { candidate: trimmed.to_string() }).await;
    }

    /// Local ICE candidate SDP strings gathered before creating the offer/answer.
    pub fn local_candidates(&self) -> &[String] {
        &self.local_candidates
    }

    /// Negotiated DTLS version (`DTLS 1.3` or `DTLS 1.2`) once the handshake succeeds.
    pub fn dtls_version(&self) -> Option<DtlsNegotiated> {
        self.dtls_slot.version()
    }

    /// Key exchange group the DTLS handshake agreed (X25519MLKEM768 when both
    /// ends support the post-quantum hybrid).
    pub fn dtls_key_exchange(&self) -> Option<DtlsKeyExchange> {
        self.dtls_slot.key_exchange()
    }

    /// Look up a predeclared channel by label (offerer side).
    pub async fn channel_by_label(&self, label: &str) -> Option<RtcChannel> {
        self.channels.lock().await.values().find(|c| c.label() == label).cloned()
    }

    /// Receive the next remotely-opened DataChannel (answerer side).
    pub async fn next_incoming_channel(&self) -> Option<RtcChannel> {
        self.incoming_rx.lock().await.recv().await
    }

    /// Wait until ICE + DTLS reach `Connected`.
    pub async fn wait_connected(&self, timeout: Duration) -> Result<(), String> {
        let mut connected = self.connected_rx.clone();
        let mut closed = self.closed_rx.clone();
        tokio::time::timeout(timeout, async {
            loop {
                if *connected.borrow() {
                    return Ok(());
                }
                if let Some(reason) = closed.borrow().clone() {
                    return Err(reason);
                }
                tokio::select! {
                    r = connected.changed() => {
                        if r.is_err() { return Err("peer driver stopped".into()); }
                    }
                    r = closed.changed() => {
                        if r.is_err() { return Err("peer driver stopped".into()); }
                    }
                }
            }
        })
        .await
        .map_err(|_| "WebRTC connection timed out".to_string())?
    }

    pub fn closed_watch(&self) -> watch::Receiver<Option<String>> {
        self.closed_rx.clone()
    }

    pub fn is_closed(&self) -> bool {
        self.closed_flag.load(Ordering::Acquire)
    }

    pub fn closed_notify(&self) -> Arc<Notify> {
        self.closed_notify.clone()
    }

    pub fn close(&self) {
        if let Err(mpsc::error::TrySendError::Full(_)) = self.cmd_tx.try_send(DriverCmd::Close)
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let tx = self.cmd_tx.clone();
            runtime.spawn(async move {
                let _ = tx.send(DriverCmd::Close).await;
            });
        }
    }

    pub fn media_tracks(&self) -> watch::Receiver<Vec<MediaTrack>> {
        self.media.tracks.clone()
    }

    /// A per-track counter keeps keyframe requests observable even when media
    /// consumers are slow. It does not share a queue with screen frames.
    pub fn keyframe_requests(&self) -> watch::Receiver<HashMap<Mid, u64>> {
        self.media.keyframes.clone()
    }

    /// Feed the current network estimate to the platform encoder's bitrate and
    /// capture scheduler. CPU/GPU work can be reduced before queues accumulate.
    pub fn bandwidth_estimates(&self) -> watch::Receiver<Option<BweKind>> {
        self.media.bandwidth.clone()
    }

    pub async fn next_video(&self) -> Option<MediaData> {
        self.media.video_rx.lock().await.recv().await
    }
    pub async fn next_audio(&self) -> Option<MediaData> {
        self.media.audio_rx.lock().await.recv().await
    }

    pub async fn media_parameters(&self, mid: Mid) -> Result<Vec<PayloadParams>, String> {
        let (reply, receive) = oneshot::channel();
        self.cmd_tx.send(DriverCmd::MediaParameters { mid, reply }).await.map_err(|_| "Media driver stopped".to_string())?;
        receive.await.map_err(|_| "Media driver closed".to_string())?
    }

    /// Send one encoded frame. At most two frames can wait in the native
    /// driver; a busy caller must drop/defer capture rather than grow memory.
    pub async fn send_encoded(&self, mid: Mid, pt: Pt, timestamp: Duration, data: Vec<u8>) -> Result<(), String> {
        if data.is_empty() || data.len() > MAX_VIDEO_FRAME_BYTES {
            return Err("Encoded media frame exceeds bounds".into());
        }
        let permit = self.media.send_slots.clone().try_acquire_owned().map_err(|_| "Native media sender is busy".to_string())?;
        let (reply, receive) = oneshot::channel();
        self.cmd_tx
            .try_send(DriverCmd::SendMedia { mid, pt, timestamp, data, _permit: permit, reply })
            .map_err(|_| "Native media sender is busy or closed".to_string())?;
        receive.await.map_err(|_| "Media driver closed".to_string())?
    }

    pub async fn request_keyframe(&self, mid: Mid) -> Result<(), String> {
        let (reply, receive) = oneshot::channel();
        self.cmd_tx
            .try_send(DriverCmd::RequestKeyframe { mid, reply })
            .map_err(|_| "Media driver is busy or closed".to_string())?;
        receive.await.map_err(|_| "Media driver closed".to_string())?
    }
}

async fn init_rtc(
    config: &RtcPeerConfig,
    media: bool,
    provider: Arc<CryptoProvider>,
) -> Result<(Rtc, UdpSocket, Vec<TurnAllocation>, Vec<String>, DtlsVersionTracker), String> {
    let loopback_only = config.is_loopback_only();
    let bind_addr = if loopback_only {
        config.udp_addrs.first().cloned().unwrap_or_else(|| "127.0.0.1:0".into())
    } else {
        config.udp_addrs.first().cloned().unwrap_or_else(|| "0.0.0.0:0".into())
    };
    let socket = UdpSocket::bind(&bind_addr).await.map_err(|e| format!("UDP bind {bind_addr} failed: {e}"))?;
    let bound = socket.local_addr().map_err(|e| format!("local_addr failed: {e}"))?;

    let cert = generate_dtls_certificate().ok_or_else(|| "failed to generate ECDSA P-256 DTLS certificate".to_string())?;
    let tracker = DtlsVersionTracker::register(&cert);
    let now = Instant::now();
    let mut rtc_cfg = RtcConfig::new()
        .set_crypto_provider(provider)
        .set_dtls_cert(cert)
        .set_dtls_version(config.dtls_policy.to_str0m())
        .set_fingerprint_verification(true)
        .set_sctp_max_message_size(256 * 1024);
    if media {
        rtc_cfg = rtc_cfg.enable_bwe(Some(str0m::bwe::Bitrate::mbps(4))).set_send_buffer_audio(16).set_send_buffer_video(4096);
    }
    rtc_cfg.set_max_stun_rto(Duration::from_secs(3));
    rtc_cfg.set_max_stun_retransmits(120);
    let mut rtc = rtc_cfg.build(now);

    let mut local_candidates = Vec::new();
    let mut base_candidate_addr = bound;

    // 1. Add host candidate(s). When bound to 0.0.0.0, also register 127.0.0.1 so
    // same-machine peers (e.g. AutoYou.app / aiortc) can complete ICE + DTLS over loopback.
    let mut host_ips = if bound.ip().is_unspecified() { local_host_ips(loopback_only) } else { vec![bound.ip()] };
    if bound.ip().is_unspecified() && bound.is_ipv4() && !host_ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)) {
        host_ips.push(IpAddr::V4(Ipv4Addr::LOCALHOST));
    }
    for ip in host_ips {
        let addr = SocketAddr::new(ip, bound.port());
        if base_candidate_addr.ip().is_unspecified() {
            base_candidate_addr = addr;
        }
        if let Ok(cand) = Candidate::host(addr, Protocol::Udp)
            && let Some(added) = rtc.add_local_candidate(cand)
        {
            local_candidates.push(added.to_sdp_string());
        }
    }
    if base_candidate_addr.ip().is_unspecified() {
        base_candidate_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound.port());
    }

    // 2. Discover STUN server-reflexive & TURN relayed candidates when non-loopback and ICE servers exist.
    let mut turn_alloc: Vec<TurnAllocation> = Vec::new();
    let mut got_srflx = false;
    if !loopback_only {
        // Never mutate config. Some pairing protocols encode its public list in an offer.
        let managed = if config.local_ice { crate::ice::for_profile(config.ice_profile.as_deref())? } else { None };
        let public_only = managed.is_none();
        let servers = managed.as_deref().unwrap_or(&config.ice_servers);
        for server in servers {
            for url in &server.urls {
                let lower = url.trim().to_ascii_lowercase();
                if lower.starts_with("stun:") && !got_srflx {
                    if let Some(srflx) = stun_discover_srflx_with_policy(&socket, url, STUN_PROBE_TIMEOUT, public_only).await
                        && let Ok(cand) = Candidate::server_reflexive(srflx, base_candidate_addr, Protocol::Udp)
                        && let Some(added) = rtc.add_local_candidate(cand)
                    {
                        local_candidates.push(added.to_sdp_string());
                        got_srflx = true;
                    }
                } else if (lower.starts_with("turn:") || lower.starts_with("turns:"))
                    && turn_alloc.len() < 8
                    && !server.username.is_empty()
                    && let Some(alloc) = TurnAllocation::allocate_with_policy(
                        &socket,
                        url,
                        &server.username,
                        &server.credential,
                        TURN_ALLOC_TIMEOUT,
                        public_only,
                    )
                    .await
                {
                    if !got_srflx
                        && let Some(srflx) = alloc.srflx_addr
                        && let Ok(cand) = Candidate::server_reflexive(srflx, base_candidate_addr, Protocol::Udp)
                        && let Some(added) = rtc.add_local_candidate(cand)
                    {
                        local_candidates.push(added.to_sdp_string());
                        got_srflx = true;
                    }
                    if let Ok(cand) = Candidate::relayed(alloc.relayed_addr, base_candidate_addr, Protocol::Udp)
                        && let Some(added) = rtc.add_local_candidate(cand)
                    {
                        local_candidates.push(added.to_sdp_string());
                    }
                    turn_alloc.push(alloc);
                }
            }
        }
    }

    Ok((rtc, socket, turn_alloc, local_candidates, tracker))
}

fn spawn_driver(
    rtc: Rtc,
    socket: UdpSocket,
    turn: Vec<TurnAllocation>,
    local_candidates: Vec<String>,
    tracker: DtlsVersionTracker,
    pending_offer: Option<(SdpPendingOffer, Vec<Mid>)>,
    predeclared: Vec<(ChannelId, String)>,
) -> RtcPeer {
    let (cmd_tx, cmd_rx) = mpsc::channel::<DriverCmd>(256);
    let (incoming_tx, incoming_rx) = mpsc::channel::<RtcChannel>(16);
    let (connected_tx, connected_rx) = watch::channel(false);
    let (closed_tx, closed_rx) = watch::channel(None);
    let (tracks_tx, tracks_rx) = watch::channel(Vec::new());
    let (keyframes_tx, keyframes_rx) = watch::channel(HashMap::new());
    let (video_tx, video_rx) = mpsc::channel(2);
    let (audio_tx, audio_rx) = mpsc::channel(8);
    let (bandwidth_tx, bandwidth_rx) = watch::channel(None);
    let media_senders = MediaSenders { tracks: tracks_tx, keyframes: keyframes_tx, video_tx, audio_tx, bandwidth: bandwidth_tx };
    let dtls_slot = tracker.handle();
    let closed_flag = Arc::new(AtomicBool::new(false));
    let closed_notify = Arc::new(Notify::new());
    let mut initial_channels = HashMap::new();
    let mut chan_senders: ChannelSenderMap = HashMap::new();
    for (cid, label) in predeclared {
        let (msg_tx, msg_rx) = mpsc::channel(1024);
        let (open_tx, open_rx) = watch::channel(false);
        let (ch_closed_tx, ch_closed_rx) = watch::channel(false);
        initial_channels.insert(
            cid,
            RtcChannel {
                id: cid,
                cmd_tx: cmd_tx.clone(),
                state: Arc::new(ChannelState { label, rx: Mutex::new(msg_rx), open_rx, closed_rx: ch_closed_rx }),
            },
        );
        chan_senders.insert(cid, (msg_tx, open_tx, ch_closed_tx));
    }
    let channels_map = Arc::new(Mutex::new(initial_channels));

    let driver_channels = channels_map.clone();
    let driver_cmd_tx = cmd_tx.clone();
    let driver_closed_flag = closed_flag.clone();
    let driver_closed_notify = closed_notify.clone();

    tokio::spawn(async move {
        let _tracker_guard = tracker;
        run_driver(
            rtc,
            socket,
            turn,
            pending_offer,
            cmd_rx,
            driver_cmd_tx,
            driver_channels,
            chan_senders,
            incoming_tx,
            connected_tx,
            closed_tx,
            driver_closed_flag,
            driver_closed_notify,
            media_senders,
        )
        .await;
    });

    RtcPeer {
        cmd_tx,
        local_candidates,
        channels: channels_map,
        incoming_rx: Mutex::new(incoming_rx),
        connected_rx,
        closed_rx,
        dtls_slot,
        closed_flag,
        closed_notify,
        media: MediaChannels {
            tracks: tracks_rx,
            keyframes: keyframes_rx,
            video_rx: Mutex::new(video_rx),
            audio_rx: Mutex::new(audio_rx),
            send_slots: Arc::new(Semaphore::new(2)),
            bandwidth: bandwidth_rx,
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_driver(
    mut rtc: Rtc,
    socket: UdpSocket,
    mut turn: Vec<TurnAllocation>,
    mut pending_offer: Option<(SdpPendingOffer, Vec<Mid>)>,
    mut cmd_rx: mpsc::Receiver<DriverCmd>,
    cmd_tx: mpsc::Sender<DriverCmd>,
    channels_map: Arc<Mutex<HashMap<ChannelId, RtcChannel>>>,
    mut chan_senders: ChannelSenderMap,
    incoming_tx: mpsc::Sender<RtcChannel>,
    connected_tx: watch::Sender<bool>,
    closed_tx: watch::Sender<Option<String>>,
    closed_flag: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
    media: MediaSenders,
) {
    let local_bound = socket.local_addr().unwrap_or_else(|_| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
    let local_receive_ip = if local_bound.ip().is_unspecified() {
        local_host_ips(false).into_iter().next().unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    } else {
        local_bound.ip()
    };
    let local_receive_addr = SocketAddr::new(local_receive_ip, local_bound.port());

    let created_at = Instant::now();
    let mut ever_connected = false;
    let mut disconnected_since: Option<Instant> = None;
    let mut warned_lan_blocked = false;
    let mut pending_writes: HashMap<ChannelId, VecDeque<PendingWrite>> = HashMap::new();
    let (relay_tx, mut relay_rx) = mpsc::channel(256);
    for allocation in &mut turn {
        allocation.route_stream(relay_tx.clone());
    }
    let mut recv_buf = vec![0u8; 65_536];
    let mut next_turn_refresh = Instant::now() + TURN_REFRESH_INTERVAL;
    let mut close_reason: Option<String> = None;
    let mut video_gaps = HashSet::new();
    let mut last_pli: HashMap<Mid, Instant> = HashMap::new();

    'outer: loop {
        // 1. Drain all str0m outputs until Output::Timeout (maintains single-mutation invariant).
        let next_timeout = loop {
            if !rtc.is_alive() {
                close_reason.get_or_insert_with(|| "webrtc peer closed".into());
                break 'outer;
            }
            match rtc.poll_output() {
                Ok(Output::Timeout(t)) => break t,
                Ok(Output::Transmit(tx)) => {
                    if let Some(alloc) = turn.iter_mut().find(|a| a.relayed_addr == tx.source) {
                        if let Some(perm_pkt) = alloc.maybe_create_permission(tx.destination) {
                            alloc.transmit(&socket, &perm_pkt).await;
                        }
                        let wrapped = alloc.wrap_send(tx.destination, &tx.contents);
                        alloc.transmit(&socket, &wrapped).await;
                    } else if let Err(err) = socket.send_to(&tx.contents, tx.destination).await
                        && !warned_lan_blocked
                        && matches!(err.raw_os_error(), Some(65) | Some(1) | Some(13))
                        && !tx.destination.ip().is_loopback()
                    {
                        warned_lan_blocked = true;
                        tracing::warn!(
                            dest = %tx.destination,
                            error = %err,
                            "UDP send blocked by OS (check macOS System Settings -> Privacy & Security -> Local Network)"
                        );
                    }
                }
                Ok(Output::Event(event)) => match event {
                    Event::EgressBitrateEstimate(estimate) => {
                        let _ = media.bandwidth.send(Some(estimate));
                    }
                    Event::MediaAdded(track) => {
                        media.tracks.send_modify(|tracks| {
                            if tracks.len() < 8 && !tracks.iter().any(|item| item.mid == track.mid) {
                                tracks.push(MediaTrack { mid: track.mid, kind: track.kind, direction: track.direction });
                            }
                        });
                    }
                    Event::MediaChanged(track) => {
                        media.tracks.send_modify(|tracks| {
                            if let Some(item) = tracks.iter_mut().find(|item| item.mid == track.mid) {
                                item.direction = track.direction;
                            }
                        });
                    }
                    Event::KeyframeRequest(request) => {
                        if media.tracks.borrow().iter().any(|track| track.mid == request.mid) {
                            media.keyframes.send_modify(|counts| {
                                let value = counts.entry(request.mid).or_insert(0);
                                *value = value.wrapping_add(1);
                            });
                        }
                    }
                    Event::MediaData(frame) => {
                        if !media.tracks.borrow().iter().any(|track| track.mid == frame.mid) {
                            continue;
                        }
                        let codec = frame.params.spec().codec;
                        if codec == Codec::Opus && frame.data.len() <= MAX_AUDIO_FRAME_BYTES {
                            // Audio is independent of video backpressure. Late audio is dropped.
                            let _ = media.audio_tx.try_send(frame);
                        } else if matches!(codec, Codec::H264 | Codec::Vp8) && frame.data.len() <= MAX_VIDEO_FRAME_BYTES {
                            let mid = frame.mid;
                            let keyframe = frame.is_keyframe();
                            if !frame.contiguous && !keyframe {
                                video_gaps.insert(mid);
                            }
                            if keyframe {
                                video_gaps.remove(&mid);
                            }
                            if video_gaps.contains(&mid) || media.video_tx.try_send(frame).is_err() {
                                video_gaps.insert(mid);
                                let now = Instant::now();
                                if last_pli.get(&mid).is_none_or(|last| now.duration_since(*last) >= Duration::from_millis(500)) {
                                    if let Some(mut writer) = rtc.writer(mid) {
                                        let _ = writer.request_keyframe(None, KeyframeRequestKind::Pli);
                                    }
                                    last_pli.insert(mid, now);
                                }
                            }
                        }
                    }
                    Event::Connected => {
                        ever_connected = true;
                        disconnected_since = None;
                        let _ = connected_tx.send(true);
                    }
                    Event::IceConnectionStateChange(IceConnectionState::Connected | IceConnectionState::Completed) => {
                        disconnected_since = None;
                    }
                    Event::IceConnectionStateChange(IceConnectionState::Disconnected) => {
                        if ever_connected {
                            if disconnected_since.is_none() {
                                tracing::debug!("webrtc ice temporarily disconnected; waiting for recovery");
                                disconnected_since = Some(Instant::now());
                            }
                        } else if created_at.elapsed() >= HANDSHAKE_ICE_GRACE {
                            close_reason = Some("webrtc ice disconnected".into());
                            break 'outer;
                        }
                    }
                    Event::Closed => {
                        close_reason = Some("webrtc dtls/sctp closed".into());
                        break 'outer;
                    }
                    Event::ChannelOpen(cid, label) => {
                        if let Some(mut ch) = rtc.channel(cid) {
                            ch.set_buffered_amount_low_threshold(64 * 1024);
                        }
                        if let Some((_, open_tx, _)) = chan_senders.get(&cid) {
                            let _ = open_tx.send(true);
                        } else {
                            let (msg_tx, msg_rx) = mpsc::channel(1024);
                            let (open_tx, open_rx) = watch::channel(true);
                            let (ch_closed_tx, ch_closed_rx) = watch::channel(false);
                            let handle = RtcChannel {
                                id: cid,
                                cmd_tx: cmd_tx.clone(),
                                state: Arc::new(ChannelState { label, rx: Mutex::new(msg_rx), open_rx, closed_rx: ch_closed_rx }),
                            };
                            channels_map.lock().await.insert(cid, handle.clone());
                            chan_senders.insert(cid, (msg_tx, open_tx, ch_closed_tx));
                            let _ = incoming_tx.try_send(handle);
                        }
                    }
                    Event::ChannelData(cd) => {
                        if ever_connected {
                            disconnected_since = None;
                        }
                        if let Some((msg_tx, open_tx, _)) = chan_senders.get(&cd.id) {
                            let _ = open_tx.send(true);
                            let msg = RtcMessage { is_string: !cd.binary, data: Bytes::from(cd.data) };
                            if msg_tx.try_send(msg).is_err() {
                                close_reason = Some("Data channel receiver stopped or overloaded".into());
                                break 'outer;
                            }
                        }
                    }
                    Event::ChannelClose(cid) => {
                        if let Some((_, _, ch_closed_tx)) = chan_senders.get(&cid) {
                            let _ = ch_closed_tx.send(true);
                        }
                        if let Some(queue) = pending_writes.remove(&cid) {
                            for pw in queue {
                                let _ = pw.reply.send(Err("data channel closed".into()));
                            }
                        }
                    }
                    Event::ChannelBufferedAmountLow(cid) => {
                        flush_pending_writes(&mut rtc, &mut pending_writes, cid);
                    }
                    _ => {}
                },
                Err(err) => {
                    close_reason = Some(format!("webrtc error: {err}"));
                    break 'outer;
                }
            }
        };

        // 2. Flush any queued channel writes if SCTP buffer has room (one mutation, then re-drain).
        if flush_any_pending_write(&mut rtc, &mut pending_writes) {
            continue;
        }

        // 3. Enforce sustained ICE disconnect grace and periodic TURN refresh if active.
        let now = Instant::now();
        if let Some(since) = disconnected_since
            && now.duration_since(since) >= CONNECTED_ICE_DISCONNECT_GRACE
        {
            close_reason = Some("webrtc ice disconnected".into());
            break 'outer;
        }
        if now >= next_turn_refresh {
            for alloc in &turn {
                let pkt = alloc.build_refresh();
                alloc.transmit(&socket, &pkt).await;
                for request in alloc.renew_permissions() {
                    alloc.transmit(&socket, &request).await;
                }
            }
            next_turn_refresh = now + TURN_REFRESH_INTERVAL;
        }

        let wait_dur = next_timeout.saturating_duration_since(now).max(Duration::from_millis(1)).min(Duration::from_millis(50));
        let sleep = tokio::time::sleep(wait_dur);
        tokio::pin!(sleep);

        tokio::select! {
            _ = &mut sleep => {
                if let Err(err) = rtc.handle_input(Input::Timeout(Instant::now())) {
                    close_reason = Some(format!("webrtc timeout error: {err}"));
                    break 'outer;
                }
            }
            recv_res = async {
                tokio::select!{
                    data=socket.recv_from(&mut recv_buf)=>data.map(|(n,source)|(n,source,false)),
                    Some((relay,packet))=relay_rx.recv()=>{
                        let len=packet.len().min(recv_buf.len());
                        recv_buf[..len].copy_from_slice(&packet[..len]);
                        Ok((len,relay,true))
                    }
                }
            } => {
                match recv_res {
                    Ok((n, source,stream)) if n > 0 => {
                        let pkt = &recv_buf[..n];
                        let now = Instant::now();
                        // Unwrap TURN Data Indications if coming from our relay server.
                        let (effective_src, effective_dst, effective_bytes): (SocketAddr, SocketAddr, &[u8]) =
                            if let Some(alloc) = turn.iter().find(|a|a.matches_source(source,stream))
                            {
                                if let Some((peer_addr, inner)) = TurnAllocation::unwrap_data_indication(pkt) {
                                    if let Ok(contents) = inner.as_slice().try_into() {
                                        let receive = Receive {
                                            proto: Protocol::Udp,
                                            source: peer_addr,
                                            destination: alloc.relayed_addr,
                                            contents,
                                        };
                                        if let Err(err) = rtc.handle_input(Input::Receive(now, receive)) {
                                            tracing::debug!("str0m TURN packet rejected: {err}");
                                        }
                                    }
                                    continue 'outer;
                                } else {
                                    // TURN Allocate/Permission/Refresh response: ignored once active.
                                    continue 'outer;
                                }
                            } else {
                                let dst = if source.ip().is_loopback() {
                                    SocketAddr::new(source.ip(), local_bound.port())
                                } else {
                                    local_receive_addr
                                };
                                (source, dst, pkt)
                            };
                        if let Ok(contents) = effective_bytes.try_into() {
                            let receive = Receive {
                                proto: Protocol::Udp,
                                source: effective_src,
                                destination: effective_dst,
                                contents,
                            };
                            if let Err(err) = rtc.handle_input(Input::Receive(now, receive)) {
                                tracing::debug!("str0m packet rejected: {err}");
                            }
                        }
                    }
                    Ok(_) => {}
                    Err(err) => {
                        // On Windows, ICMP Port Unreachable can surface as ConnectionReset on UDP sockets.
                        if err.kind() != std::io::ErrorKind::ConnectionReset
                            && err.kind() != std::io::ErrorKind::WouldBlock
                        {
                            tracing::debug!("UDP recv error: {err}");
                        }
                    }
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    close_reason = Some("webrtc peer dropped".into());
                    break 'outer;
                };
                match cmd {
                    DriverCmd::MediaParameters { mid, reply } => {
                        let params = rtc.writer(mid).map(|writer| writer.payload_params().cloned().collect()).ok_or_else(|| "Unknown native media track".to_string());
                        let _ = reply.send(params);
                    }
                    DriverCmd::SendMedia { mid, pt, timestamp, data, _permit, reply } => {
                        let result = if let Some(writer) = rtc.writer(mid) {
                            let codec = writer.payload_params().find(|params| params.pt() == pt).map(|params| params.spec().codec);
                            match codec {
                                Some(Codec::Opus) if data.len() <= MAX_AUDIO_FRAME_BYTES => writer.write(pt, Instant::now(), timestamp.into(), data).map_err(|error| error.to_string()),
                                Some(Codec::H264 | Codec::Vp8) => writer.write(pt, Instant::now(), timestamp.into(), data).map_err(|error| error.to_string()),
                                _ => Err("Media codec or frame size was not negotiated".into()),
                            }
                        } else { Err("Unknown native media track".into()) };
                        let _ = reply.send(result);
                    }
                    DriverCmd::RequestKeyframe { mid, reply } => {
                        let result = rtc.writer(mid).ok_or_else(|| "Unknown native media track".to_string())
                            .and_then(|mut writer| writer.request_keyframe(None, KeyframeRequestKind::Pli).map_err(|error| error.to_string()));
                        let _ = reply.send(result);
                    }
                    DriverCmd::AcceptAnswer { answer_sdp, reply } => {
                        let res = match pending_offer.take() {
                            None => Err("no pending SDP offer".into()),
                            Some((pending, mids)) => match SdpAnswer::from_sdp_string(&answer_sdp) {
                                Ok(answer) => {
                                    let result = rtc.sdp_api().accept_answer(pending, answer).map_err(|e| format!("accept_answer failed: {e}"));
                                    if result.is_ok() {
                                        let tracks = mids.into_iter().filter_map(|mid| rtc.media(mid).map(|track| MediaTrack { mid, kind: track.kind(), direction: track.direction() })).collect();
                                        let _ = media.tracks.send(tracks);
                                    }
                                    result
                                },
                                Err(e) => Err(format!("invalid answer SDP: {e}")),
                            },
                        };
                        let _ = reply.send(res);
                    }
                    DriverCmd::AddRemoteCandidate { candidate } => {
                        let line = candidate.trim().strip_prefix("a=").unwrap_or(candidate.trim());
                        if let Ok(c) = Candidate::from_sdp_string(line) {
                            rtc.add_remote_candidate(c);
                        }
                    }
                    DriverCmd::Send { id, binary, data, reply } => {
                        let queue = pending_writes.entry(id).or_default();
                        if queue.is_empty() {
                            if let Some(mut ch) = rtc.channel(id) {
                                match ch.write(binary, &data) {
                                    Ok(true) => {
                                        let _ = reply.send(Ok(()));
                                    }
                                    Ok(false) => {
                                        queue.push_back(PendingWrite { binary, data, reply });
                                    }
                                    Err(e) => {
                                        let _ = reply.send(Err(e.to_string()));
                                    }
                                }
                            } else {
                                queue.push_back(PendingWrite { binary, data, reply });
                            }
                        } else {
                            queue.push_back(PendingWrite { binary, data, reply });
                        }
                    }
                    DriverCmd::Close => {
                        close_reason = Some("closed locally".into());
                        // str0m queues SCTP shutdown and DTLS close_notify. Keep
                        // polling to transmit both before dropping the socket.
                        if let Err(err) = rtc.close() {
                            tracing::debug!(%err, "could not finish WebRTC shutdown");
                            break 'outer;
                        }
                        continue 'outer;
                    }
                }
            }
        }
    }

    let reason = close_reason.unwrap_or_else(|| "webrtc closed".into());
    closed_flag.store(true, Ordering::Release);
    for (_, (_, _, ch_closed_tx)) in chan_senders {
        let _ = ch_closed_tx.send(true);
    }
    for (_, queue) in pending_writes {
        for pw in queue {
            let _ = pw.reply.send(Err(reason.clone()));
        }
    }
    let _ = closed_tx.send(Some(reason));
    closed_notify.notify_waiters();
}

fn flush_pending_writes(rtc: &mut Rtc, pending: &mut HashMap<ChannelId, VecDeque<PendingWrite>>, cid: ChannelId) -> bool {
    let Some(queue) = pending.get_mut(&cid) else { return false };
    let Some(mut ch) = rtc.channel(cid) else { return false };
    let Some(front) = queue.front() else { return false };
    match ch.write(front.binary, &front.data) {
        Ok(true) => {
            if let Some(done) = queue.pop_front() {
                let _ = done.reply.send(Ok(()));
            }
            true
        }
        Ok(false) => false,
        Err(e) => {
            if let Some(done) = queue.pop_front() {
                let _ = done.reply.send(Err(e.to_string()));
            }
            true
        }
    }
}

fn flush_any_pending_write(rtc: &mut Rtc, pending: &mut HashMap<ChannelId, VecDeque<PendingWrite>>) -> bool {
    let ids: Vec<ChannelId> = pending.iter().filter(|(_, q)| !q.is_empty()).map(|(id, _)| *id).collect();
    for cid in ids {
        if flush_pending_writes(rtc, pending, cid) {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn local_close_promptly_wakes_remote_peer() {
        let config = RtcPeerConfig::loopback();
        let (caller, offer) = RtcPeer::create_offer(&config, &[DataChannelSpec::reliable("chat")]).await.unwrap();
        let (callee, answer) = RtcPeer::accept_offer(&config, &offer).await.unwrap();
        caller.accept_answer(&answer).await.unwrap();
        let mut remote = callee.closed_watch();
        tokio::time::timeout(Duration::from_secs(5), callee.next_incoming_channel()).await.unwrap().unwrap();
        caller.close();
        tokio::time::timeout(Duration::from_secs(2), remote.changed()).await.unwrap().unwrap();
        assert!(remote.borrow().is_some());
    }

    #[tokio::test]
    async fn closed_channel_wakes_a_receiver_even_while_the_driver_keeps_its_sender() {
        let (peer, _) = RtcPeer::create_offer(&RtcPeerConfig::loopback(), &[DataChannelSpec::reliable("chat")]).await.unwrap();
        let original = peer.channel_by_label("chat").await.unwrap();
        let (_messages, receiver) = mpsc::channel(1);
        let (_opened, open_rx) = watch::channel(true);
        let (closed, closed_rx) = watch::channel(false);
        let channel = RtcChannel {
            id: original.id,
            cmd_tx: original.cmd_tx.clone(),
            state: Arc::new(ChannelState { label: "chat".into(), rx: Mutex::new(receiver), open_rx, closed_rx }),
        };
        let waiting = tokio::spawn({
            let channel = channel.clone();
            async move { channel.recv().await }
        });
        tokio::task::yield_now().await;
        closed.send(true).unwrap();
        assert!(tokio::time::timeout(Duration::from_secs(1), waiting).await.unwrap().unwrap().is_none());
        assert!(channel.recv().await.is_none());
        assert!(channel.wait_open().await.is_err(), "a previously open channel must stay closed");
        peer.close();
    }
}
