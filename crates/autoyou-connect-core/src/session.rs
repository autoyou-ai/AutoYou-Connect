// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! An admitted two-way session over one [`crate::Link`].
//!
//! Every inbound frame is checked against the session generation and the
//! remote principal's scopes before it is reordered and dispatched. Stream
//! `0` of the control/application lanes carries JSON envelopes; any other
//! stream id carries [`StreamRecord`]s of a [`ConnectStream`].

use crate::streams::{BRIDGE_BYTES, CREDIT_BATCH, ConnectStream, Inbound, StreamEntry};
use crate::{ConnectError, Delivery, SharedLink};
use autoyou_connect_wire::{
    Frame, Lane, MessageType, VerifiedPrincipal,
    call::CallEvent,
    endpoint_string,
    envelope::Envelope,
    media::MediaFrame,
    now_ms,
    ordering::OrderedReceiver,
    stream::{INITIAL_WINDOW, MAX_DATA_BYTES, StreamRecord},
};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch};

const EVENT_QUEUE: usize = 4096;
const INCOMING_QUEUE: usize = 128;
const OPEN_TIMEOUT: Duration = Duration::from_secs(20);
const PING_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRole {
    Host,
    Client,
}

#[derive(Debug, Clone)]
pub enum SessionEvent {
    Chat {
        text: String,
        envelope: Envelope,
    },
    Call(CallEvent),
    /// Any other envelope: `http_request`, `peer_control`, application JSON.
    Message(Envelope),
    Media(MediaFrame),
    Input(Vec<u8>),
    /// Round-trip time measured on this side's monotonic clock.
    Rtt(f64),
    Closed(String),
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Answers selected envelopes (for example `http_request`) inside the
/// session instead of surfacing them as events.
#[async_trait::async_trait]
pub trait EnvelopeHandler: Send + Sync + 'static {
    fn wants(&self, message_type: MessageType) -> bool;
    async fn handle(&self, envelope: Envelope) -> Option<Envelope>;
}

struct Inner {
    handler: Mutex<Option<Arc<dyn EnvelopeHandler>>>,
    link: SharedLink,
    role: SessionRole,
    principal: VerifiedPrincipal,
    generation: u64,
    remote_id: String,
    peer_name: Option<String>,
    sequences: Mutex<HashMap<(u8, u64), u64>>,
    streams: Mutex<HashMap<(u8, u64), StreamEntry>>,
    ordering: Mutex<OrderedReceiver>,
    next_stream: AtomicU64,
    events_tx: mpsc::Sender<SessionEvent>,
    events_rx: tokio::sync::Mutex<mpsc::Receiver<SessionEvent>>,
    incoming_tx: mpsc::Sender<IncomingStream>,
    incoming_rx: tokio::sync::Mutex<mpsc::Receiver<IncomingStream>>,
    pings: Mutex<HashMap<u64, Instant>>,
    ping_nonce: AtomicU64,
    rtt_ms: Mutex<Option<f64>>,
    handler_permits: Arc<tokio::sync::Semaphore>,
    closed: watch::Sender<Option<String>>,
}

/// A cheap, cloneable handle to a live session.
#[derive(Clone)]
pub struct Session {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("remote", &self.inner.remote_id)
            .field("role", &self.inner.role)
            .field("generation", &self.inner.generation)
            .finish()
    }
}

/// A stream the remote side wants to open; accept or reject it.
pub struct IncomingStream {
    inner: Arc<Inner>,
    lane: Lane,
    id: u64,
    metadata: Value,
    settled: bool,
}

impl IncomingStream {
    pub fn metadata(&self) -> &Value {
        &self.metadata
    }
    pub fn lane(&self) -> Lane {
        self.lane
    }
    pub fn id(&self) -> u64 {
        self.id
    }
    pub fn session(&self) -> Session {
        Session { inner: self.inner.clone() }
    }

    pub async fn accept(mut self, reply: Value) -> Result<ConnectStream, ConnectError> {
        self.settled = true;
        let inner = self.inner.clone();
        inner.send_record(self.lane, self.id, StreamRecord::Accept(reply)).await?;
        Ok(Inner::spawn_pumps(&inner, self.lane, self.id, std::mem::take(&mut self.metadata)))
    }

    pub async fn reject(mut self, reason: &str) {
        self.settled = true;
        self.inner.abort_stream(self.lane, self.id, reason).await;
    }
}

impl Drop for IncomingStream {
    fn drop(&mut self) {
        if !self.settled {
            let inner = self.inner.clone();
            let (lane, id) = (self.lane, self.id);
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move { inner.abort_stream(lane, id, "not accepted").await });
            }
        }
    }
}

impl Session {
    /// Start the session runtime on an admitted link. `principal` is what the
    /// remote side is allowed to do here.
    pub fn start(link: SharedLink, role: SessionRole, principal: VerifiedPrincipal, peer_name: Option<String>) -> Self {
        let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
        let (incoming_tx, incoming_rx) = mpsc::channel(INCOMING_QUEUE);
        let remote_id = endpoint_string(&link.info().remote_id).unwrap_or_default();
        let inner = Arc::new(Inner {
            handler: Mutex::new(None),
            link,
            role,
            generation: principal.generation,
            principal,
            remote_id,
            peer_name,
            sequences: Mutex::new(HashMap::new()),
            streams: Mutex::new(HashMap::new()),
            ordering: Mutex::new(OrderedReceiver::default()),
            next_stream: AtomicU64::new(if role == SessionRole::Client { 1 } else { 2 }),
            events_tx,
            events_rx: tokio::sync::Mutex::new(events_rx),
            incoming_tx,
            incoming_rx: tokio::sync::Mutex::new(incoming_rx),
            pings: Mutex::new(HashMap::new()),
            ping_nonce: AtomicU64::new(1),
            rtt_ms: Mutex::new(None),
            handler_permits: Arc::new(tokio::sync::Semaphore::new(64)),
            closed: watch::channel(None).0,
        });
        tokio::spawn(Inner::read_loop(inner.clone()));
        tokio::spawn(Inner::ping_loop(Arc::downgrade(&inner)));
        Self { inner }
    }

    pub fn role(&self) -> SessionRole {
        self.inner.role
    }
    pub fn remote_id(&self) -> &str {
        &self.inner.remote_id
    }
    pub fn peer_name(&self) -> Option<&str> {
        self.inner.peer_name.as_deref()
    }
    pub fn generation(&self) -> u64 {
        self.inner.generation
    }
    pub fn transport(&self) -> &'static str {
        self.inner.link.info().transport
    }
    pub fn path(&self) -> String {
        self.inner.link.info().path.clone()
    }
    /// Key exchange the link negotiated; `"X25519MLKEM768"` is post-quantum.
    pub fn key_exchange(&self) -> Option<&'static str> {
        self.inner.link.info().key_exchange
    }
    /// Scopes the remote side holds on this device.
    pub fn remote_scopes(&self) -> &[String] {
        &self.inner.principal.scopes
    }

    /// Long-lived transmitters must also stop when no new frames arrive
    /// after the admitted grant expires.
    pub fn permits(&self, scope: &str) -> bool {
        !self.is_closed() && self.inner.principal.expires_at_ms > now_ms() && self.inner.principal.has_scope(scope)
    }
    pub fn rtt_ms(&self) -> Option<f64> {
        *lock(&self.inner.rtt_ms)
    }
    pub fn is_closed(&self) -> bool {
        self.inner.closed.borrow().is_some()
    }

    /// Install a handler that answers matching envelopes in place.
    pub fn set_envelope_handler(&self, handler: Option<Arc<dyn EnvelopeHandler>>) {
        *lock(&self.inner.handler) = handler;
    }

    pub async fn send_envelope(&self, envelope: &Envelope) -> Result<(), ConnectError> {
        self.inner.send_envelope(envelope).await
    }

    pub async fn chat(&self, text: &str) -> Result<(), ConnectError> {
        self.inner.send_envelope(&Envelope::chat(text)).await
    }

    pub async fn call(&self, event: &CallEvent) -> Result<(), ConnectError> {
        if !event.is_valid() {
            return Err(ConnectError::Invalid("Invalid call control message".into()));
        }
        self.inner.send_envelope(&event.to_envelope()).await
    }

    /// Send one encoded media unit; it is dropped rather than delivered late.
    pub async fn send_media(&self, mut frame: MediaFrame, max_age: Duration) -> Result<(), ConnectError> {
        frame.header.generation = self.inner.generation;
        frame.header.authorization_epoch = self.inner.principal.authorization_epoch;
        let (source, sequence) = (frame.header.source_id, frame.header.sequence);
        let payload = frame.encode()?;
        self.inner.ensure_open()?;
        self.inner
            .link
            .send(Frame::new(Lane::Media, self.inner.generation, source, sequence, payload), Delivery::Realtime { max_age })
            .await
            .map_err(ConnectError::from)
    }

    pub async fn ping(&self) -> Result<(), ConnectError> {
        self.inner.send_ping().await
    }

    /// Next session event; `None` after the session closed and drained.
    pub async fn next_event(&self) -> Option<SessionEvent> {
        let mut rx = self.inner.events_rx.lock().await;
        tokio::select! {biased; event=rx.recv()=>event, _=self.closed()=>rx.try_recv().ok()}
    }

    /// Next stream the remote side opened; `None` once closed.
    pub async fn accept_stream(&self) -> Option<IncomingStream> {
        let mut rx = self.inner.incoming_rx.lock().await;
        let mut closed = self.inner.closed.subscribe();
        if closed.borrow().is_some() {
            return rx.try_recv().ok();
        }
        tokio::select! {
            stream = rx.recv() => stream,
            _ = closed.changed() => rx.try_recv().ok(),
        }
    }

    /// Open a byte stream to the remote side. `metadata` tells it what the
    /// stream is for (for example `{"kind":"tcp","service":"web"}`).
    pub async fn open_stream(&self, lane: Lane, metadata: Value) -> Result<ConnectStream, ConnectError> {
        Inner::open_stream(&self.inner, lane, metadata).await
    }

    pub fn close(&self, reason: &str) {
        self.inner.link.close(0, reason);
        self.inner.shutdown(reason.to_string());
    }

    pub async fn closed(&self) -> String {
        let mut closed = self.inner.closed.subscribe();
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

impl Inner {
    fn ensure_open(&self) -> Result<(), ConnectError> {
        match self.closed.borrow().clone() {
            Some(reason) => Err(ConnectError::Link(crate::LinkError::Closed(reason))),
            None => Ok(()),
        }
    }

    fn next_sequence(&self, lane: Lane, stream_id: u64) -> u64 {
        let mut sequences = lock(&self.sequences);
        let next = sequences.entry((lane as u8, stream_id)).or_insert(0);
        let value = *next;
        *next += 1;
        value
    }

    async fn send_frame(self: &Arc<Self>, lane: Lane, stream_id: u64, payload: Vec<u8>) -> Result<(), ConnectError> {
        self.ensure_open()?;
        if payload.len() > lane.max_payload() {
            return Err(ConnectError::Invalid("frame exceeds lane limit".into()));
        }
        // Once assigned, a sequence must reach the transport even when the caller cancels.
        let inner = self.clone();
        let sequence = self.next_sequence(lane, stream_id);
        tokio::spawn(async move {
            let frame = Frame::new(lane, inner.generation, stream_id, sequence, payload);
            let result = inner.link.send(frame, Delivery::Reliable).await;
            if let Err(error) = &result {
                inner.shutdown(error.to_string());
            }
            result.map_err(ConnectError::from)
        })
        .await
        .map_err(|err| ConnectError::Invalid(err.to_string()))?
    }

    async fn send_envelope(self: &Arc<Self>, envelope: &Envelope) -> Result<(), ConnectError> {
        // Streams own the non-zero ids of a lane; a bare envelope of any
        // family travels on stream 0 of its lane.
        self.send_frame(envelope.lane(), 0, envelope.to_vec()?).await
    }

    async fn send_record(self: &Arc<Self>, lane: Lane, id: u64, record: StreamRecord) -> Result<(), ConnectError> {
        self.send_frame(lane, id, record.encode()?).await
    }

    async fn send_ping(self: &Arc<Self>) -> Result<(), ConnectError> {
        let nonce = self.ping_nonce.fetch_add(1, Ordering::Relaxed);
        {
            let mut pings = lock(&self.pings);
            pings.retain(|_, sent| sent.elapsed() < Duration::from_secs(60));
            pings.insert(nonce, Instant::now());
        }
        let rtt = *lock(&self.rtt_ms);
        self.send_envelope(&Envelope::ping(nonce, rtt)).await
    }

    async fn ping_loop(weak: std::sync::Weak<Self>) {
        loop {
            tokio::time::sleep(PING_INTERVAL).await;
            let Some(inner) = weak.upgrade() else { return };
            if inner.closed.borrow().is_some() || inner.send_ping().await.is_err() {
                return;
            }
        }
    }

    fn emit(&self, event: SessionEvent) {
        if let Err(error) = self.events_tx.try_send(event) {
            // A dropped release after a key-down could leave a physical key
            // held. Shut down the authenticated session in that case.
            if let SessionEvent::Message(envelope) = error.into_inner()
                && envelope.additional_required_scope() == Some(autoyou_connect_wire::scope::CONTROL)
            {
                self.shutdown("desktop input queue overflow".into());
            }
            tracing::warn!(remote = %self.remote_id, "session event queue full; event dropped");
        }
    }

    async fn read_loop(inner: Arc<Self>) {
        let mut closed = inner.closed.subscribe();
        let reason = loop {
            let frame = tokio::select! {
                frame = inner.link.recv() => frame,
                _ = closed.changed() => break closed.borrow().clone().unwrap_or_default(),
            };
            let frame = match frame {
                Ok(frame) => frame,
                Err(error) => break error.to_string(),
            };
            if let Err(reason) = Inner::handle_frame(&inner, frame) {
                inner.link.close(2, &reason);
                break reason;
            }
        };
        inner.shutdown(reason);
    }

    fn handle_frame(inner: &Arc<Self>, frame: Frame) -> Result<(), String> {
        if frame.lane == Lane::Enrollment {
            return Ok(());
        }
        if frame.generation != inner.generation {
            return Err("frame from a stale session generation".into());
        }
        if inner.principal.expires_at_ms <= now_ms() {
            return Err("grant expired".into());
        }
        if let Some(scope) = frame.lane.required_scope()
            && !inner.principal.has_scope(scope)
        {
            if frame.stream_id != 0 && !frame.lane.realtime() {
                let (inner, lane, id) = (inner.clone(), frame.lane, frame.stream_id);
                tokio::spawn(async move { inner.abort_stream(lane, id, "scope denied").await });
            }
            return Ok(());
        }
        match frame.lane {
            Lane::Media => {
                if let Ok(media) = MediaFrame::decode(&frame.payload)
                    && media.header.generation == inner.generation
                    && media.header.source_id == frame.stream_id
                {
                    inner.emit(SessionEvent::Media(media));
                }
                Ok(())
            }
            Lane::Input => {
                inner.emit(SessionEvent::Input(frame.payload));
                Ok(())
            }
            _ => {
                let (lane, id) = (frame.lane, frame.stream_id);
                let ready = match lock(&inner.ordering).receive(frame) {
                    Ok(frames) => frames,
                    Err(_) if id != 0 => {
                        let inner = inner.clone();
                        tokio::spawn(async move { inner.abort_stream(lane, id, "stream reorder limit").await });
                        return Ok(());
                    }
                    Err(_) => return Err("reorder bound exceeded".into()),
                };
                for frame in ready {
                    Inner::dispatch(inner, frame)?;
                }
                Ok(())
            }
        }
    }

    fn dispatch(inner: &Arc<Self>, frame: Frame) -> Result<(), String> {
        if frame.stream_id == 0 {
            let Ok(envelope) = Envelope::from_slice(&frame.payload) else {
                tracing::debug!("dropping malformed envelope");
                return Ok(());
            };
            for scope in [envelope.required_scope(), envelope.additional_required_scope()].into_iter().flatten() {
                if !inner.principal.has_scope(scope) {
                    return Ok(());
                }
            }
            Inner::handle_envelope(inner, envelope);
            return Ok(());
        }
        let record = match StreamRecord::decode(&frame.payload) {
            Ok(record) => record,
            Err(_) => {
                let (inner, lane, id) = (inner.clone(), frame.lane, frame.stream_id);
                tokio::spawn(async move { inner.abort_stream(lane, id, "malformed stream record").await });
                return Ok(());
            }
        };
        Inner::handle_record(inner, frame.lane, frame.stream_id, record);
        Ok(())
    }

    fn handle_envelope(inner: &Arc<Self>, envelope: Envelope) {
        let handler = lock(&inner.handler).clone();
        if let Some(handler) = handler.filter(|h| h.wants(envelope.message_type())) {
            let Ok(permit) = inner.handler_permits.clone().try_acquire_owned() else {
                tracing::debug!("dropping envelope handler task: session concurrency limit reached");
                return;
            };
            let inner = inner.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Some(reply) = handler.handle(envelope).await {
                    let _ = inner.send_envelope(&reply).await;
                }
            });
            return;
        }
        match envelope.message_type() {
            MessageType::Ping => {
                let Ok(permit) = inner.handler_permits.clone().try_acquire_owned() else {
                    return;
                };
                let nonce = envelope.payload.get("nonce").and_then(Value::as_u64).unwrap_or(0);
                let inner = inner.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let _ = inner.send_envelope(&Envelope::pong(nonce)).await;
                });
            }
            MessageType::Pong => {
                let nonce = envelope.payload.get("nonce").and_then(Value::as_u64).unwrap_or(0);
                if let Some(sent) = lock(&inner.pings).remove(&nonce) {
                    let rtt = sent.elapsed().as_secs_f64() * 1000.0;
                    *lock(&inner.rtt_ms) = Some(rtt);
                    inner.emit(SessionEvent::Rtt(rtt));
                }
            }
            MessageType::Chat => {
                let text = envelope.str_field("message").or_else(|| envelope.str_field("text")).unwrap_or_default().to_string();
                inner.emit(SessionEvent::Chat { text, envelope });
            }
            MessageType::VoiceCallControl => match CallEvent::from_envelope(&envelope) {
                Some(event) => inner.emit(SessionEvent::Call(event)),
                None => inner.emit(SessionEvent::Message(envelope)),
            },
            _ => inner.emit(SessionEvent::Message(envelope)),
        }
    }

    fn ours(&self, id: u64) -> bool {
        // Client-opened streams are odd, host-opened streams even.
        (id % 2 == 1) == (self.role == SessionRole::Client)
    }

    fn handle_record(inner: &Arc<Self>, lane: Lane, id: u64, record: StreamRecord) {
        let key = (lane as u8, id);
        let mut abort: Option<&'static str> = None;
        {
            let mut streams = lock(&inner.streams);
            match record {
                StreamRecord::Open(metadata) => {
                    if inner.ours(id) || streams.contains_key(&key) || streams.len() >= 256 {
                        abort = Some("invalid stream open");
                    } else {
                        streams.insert(key, StreamEntry::new());
                        let incoming = IncomingStream { inner: inner.clone(), lane, id, metadata, settled: false };
                        if let Err(error) = inner.incoming_tx.try_send(incoming) {
                            let mut incoming = match error {
                                mpsc::error::TrySendError::Full(incoming) | mpsc::error::TrySendError::Closed(incoming) => {
                                    incoming
                                }
                            };
                            incoming.settled = true;
                            abort = Some("too many pending streams");
                        }
                    }
                }
                StreamRecord::Accept(reply) => {
                    if let Some(sender) = streams.get_mut(&key).and_then(|entry| entry.accept.take()) {
                        let _ = sender.send(Ok(reply));
                    }
                }
                // An empty record uses no credit, so queueing it would let a peer grow this queue without limit.
                StreamRecord::Data(bytes) if bytes.is_empty() => {}
                StreamRecord::Data(bytes) => {
                    if let Some(entry) = streams.get_mut(&key) {
                        let len = bytes.len() as u64;
                        let pending = entry.unconsumed.fetch_add(len, Ordering::AcqRel) + len;
                        if pending > INITIAL_WINDOW || entry.inbound_done {
                            abort = Some("flow control violation");
                        } else if let Some(tx) = &entry.inbound {
                            let _ = tx.send(Inbound::Data(bytes));
                        } else {
                            entry.early.push(Inbound::Data(bytes));
                        }
                    }
                }
                StreamRecord::End => {
                    if let Some(entry) = streams.get_mut(&key).filter(|entry| !entry.inbound_done) {
                        entry.inbound_done = true;
                        match &entry.inbound {
                            Some(tx) => {
                                let _ = tx.send(Inbound::End);
                            }
                            None => entry.early.push(Inbound::End),
                        }
                    }
                    Inner::maybe_retire_locked(inner, &mut streams, key);
                }
                StreamRecord::Abort(reason) => {
                    if let Some(mut entry) = streams.remove(&key) {
                        if let Some(sender) = entry.accept.take() {
                            let _ = sender.send(Err(reason));
                        }
                        entry.credit.abort();
                        if let Some(tx) = &entry.inbound {
                            let _ = tx.send(Inbound::Abort);
                        }
                    }
                    Inner::forget(inner, key);
                }
                StreamRecord::Credit(bytes) => {
                    if let Some(entry) = streams.get(&key) {
                        entry.credit.grant(bytes.min(INITIAL_WINDOW));
                    }
                }
            }
        }
        if let Some(reason) = abort {
            let inner = inner.clone();
            tokio::spawn(async move { inner.abort_stream(lane, id, reason).await });
        }
    }

    fn maybe_retire_locked(inner: &Arc<Self>, streams: &mut HashMap<(u8, u64), StreamEntry>, key: (u8, u64)) {
        if streams.get(&key).is_some_and(|entry| entry.inbound_done && entry.outbound_done) {
            streams.remove(&key);
            Inner::forget(inner, key);
        }
    }

    fn forget(inner: &Arc<Self>, key: (u8, u64)) {
        lock(&inner.ordering).retire(key.0, key.1);
        lock(&inner.sequences).remove(&key);
    }

    async fn abort_stream(self: &Arc<Self>, lane: Lane, id: u64, reason: &str) {
        let key = (lane as u8, id);
        let existed = {
            let mut streams = lock(&self.streams);
            match streams.remove(&key) {
                Some(mut entry) => {
                    if let Some(sender) = entry.accept.take() {
                        let _ = sender.send(Err(reason.to_string()));
                    }
                    entry.credit.abort();
                    if let Some(tx) = &entry.inbound {
                        let _ = tx.send(Inbound::Abort);
                    }
                    true
                }
                None => false,
            }
        };
        let _ = existed;
        let _ = self.send_frame(lane, id, StreamRecord::Abort(reason.to_string()).encode().unwrap_or_default()).await;
        lock(&self.ordering).retire(lane as u8, id);
        lock(&self.sequences).remove(&key);
    }

    async fn open_stream(inner: &Arc<Self>, lane: Lane, metadata: Value) -> Result<ConnectStream, ConnectError> {
        if !matches!(lane, Lane::Http | Lane::WebSocket | Lane::Binary | Lane::ServerEvents | Lane::Application) {
            return Err(ConnectError::Invalid("streams use the http, websocket, binary, events or application lane".into()));
        }
        inner.ensure_open()?;
        let id = inner.next_stream.fetch_add(2, Ordering::Relaxed);
        let (accept_tx, accept_rx) = oneshot::channel();
        {
            let mut entry = StreamEntry::new();
            entry.accept = Some(accept_tx);
            let mut streams = lock(&inner.streams);
            if streams.len() >= 256 {
                return Err(ConnectError::Denied("too many open streams".into()));
            }
            streams.insert((lane as u8, id), entry);
        }
        // An abandoned future must not strand an open entry or its credit.
        struct PendingOpen(Option<Arc<Inner>>, Lane, u64);
        impl Drop for PendingOpen {
            fn drop(&mut self) {
                if let Some(inner) = self.0.take() {
                    let (lane, id) = (self.1, self.2);
                    if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                        runtime.spawn(async move {
                            inner.abort_stream(lane, id, "open cancelled").await;
                        });
                    }
                }
            }
        }
        let mut pending = PendingOpen(Some(inner.clone()), lane, id);
        if let Err(error) = inner.send_record(lane, id, StreamRecord::Open(metadata)).await {
            pending.0 = None;
            lock(&inner.streams).remove(&(lane as u8, id));
            return Err(error);
        }
        let result = tokio::time::timeout(OPEN_TIMEOUT, accept_rx).await;
        pending.0 = None;
        match result {
            Ok(Ok(Ok(reply))) => Ok(Inner::spawn_pumps(inner, lane, id, reply)),
            Ok(Ok(Err(reason))) => Err(ConnectError::Denied(reason)),
            Ok(Err(_)) => Err(ConnectError::Link(crate::LinkError::Closed("session closed".into()))),
            Err(_) => {
                inner.abort_stream(lane, id, "open timed out").await;
                Err(ConnectError::Timeout)
            }
        }
    }

    fn spawn_pumps(inner: &Arc<Self>, lane: Lane, id: u64, metadata: Value) -> ConnectStream {
        let key = (lane as u8, id);
        let (app, bridge) = tokio::io::duplex(BRIDGE_BYTES);
        let (mut bridge_read, mut bridge_write) = tokio::io::split(bridge);
        let (in_tx, mut in_rx) = mpsc::unbounded_channel();
        let (credit, unconsumed) = {
            let mut streams = lock(&inner.streams);
            let entry = streams.entry(key).or_insert_with(StreamEntry::new);
            for early in entry.early.drain(..) {
                let _ = in_tx.send(early);
            }
            entry.inbound = Some(in_tx);
            (entry.credit.clone(), entry.unconsumed.clone())
        };

        // Application -> remote.
        let outbound = inner.clone();
        tokio::spawn(async move {
            let mut buffer = vec![0u8; MAX_DATA_BYTES];
            let mut closed = outbound.closed.subscribe();
            loop {
                let Some(available) = credit.wait().await else { return };
                let want = (available as usize).min(MAX_DATA_BYTES);
                let read = tokio::select! {
                    read = bridge_read.read(&mut buffer[..want]) => read,
                    _ = closed.changed() => return,
                };
                match read {
                    Ok(0) | Err(_) => {
                        if credit.aborted.load(Ordering::Acquire) {
                            return;
                        }
                        let _ = outbound.send_record(lane, id, StreamRecord::End).await;
                        let mut streams = lock(&outbound.streams);
                        if let Some(entry) = streams.get_mut(&key) {
                            entry.outbound_done = true;
                        }
                        Inner::maybe_retire_locked(&outbound, &mut streams, key);
                        return;
                    }
                    Ok(count) => {
                        credit.spend(count as u64);
                        let Ok(encoded) = StreamRecord::encode_data_slice(&buffer[..count]) else {
                            return;
                        };
                        if outbound.send_frame(lane, id, encoded).await.is_err() {
                            return;
                        }
                    }
                }
            }
        });

        // Remote -> application.
        let inbound = inner.clone();
        tokio::spawn(async move {
            let mut consumed = 0u64;
            while let Some(item) = in_rx.recv().await {
                match item {
                    Inbound::Data(bytes) => {
                        let len = bytes.len() as u64;
                        if bridge_write.write_all(&bytes).await.is_err() {
                            inbound.abort_stream(lane, id, "reader closed").await;
                            return;
                        }
                        unconsumed.fetch_sub(len, Ordering::AcqRel);
                        consumed += len;
                        if consumed >= CREDIT_BATCH {
                            if inbound.send_record(lane, id, StreamRecord::Credit(consumed)).await.is_err() {
                                return;
                            }
                            consumed = 0;
                        }
                    }
                    Inbound::End => {
                        let _ = bridge_write.shutdown().await;
                        return;
                    }
                    Inbound::Abort => return,
                }
            }
        });

        ConnectStream { io: app, lane, id, metadata }
    }

    fn shutdown(&self, reason: String) {
        let first = self.closed.send_if_modified(|state| {
            if state.is_none() {
                self.emit(SessionEvent::Closed(reason.clone()));
                *state = Some(reason.clone());
                true
            } else {
                false
            }
        });
        if !first {
            return;
        }
        for (_, mut entry) in lock(&self.streams).drain() {
            if let Some(sender) = entry.accept.take() {
                let _ = sender.send(Err("session closed".into()));
            }
            entry.credit.abort();
            if let Some(tx) = &entry.inbound {
                let _ = tx.send(Inbound::Abort);
            }
        }
        // Queued incoming streams hold this session alive; release them.
        if let Ok(mut incoming) = self.incoming_rx.try_lock() {
            while let Ok(mut stream) = incoming.try_recv() {
                stream.settled = true;
            }
        }
        self.link.close(0, &reason);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Link, link::memory_pair};
    use autoyou_connect_wire::{Principal, SESSION_ALPN, scope};

    #[tokio::test]
    async fn records_that_use_no_credit_are_not_queued() {
        let (peer, link) = memory_pair([1; 32], [2; 32], SESSION_ALPN, [3; 32]);
        let principal = Principal {
            endpoint_id: "synthetic-endpoint".into(),
            device_id: "synthetic-device".into(),
            owner_id: "synthetic-owner".into(),
            conversation_id: "synthetic-conversation".into(),
            generation: 1,
            authorization_epoch: 1,
            expires_at_ms: now_ms() + 60_000,
            scopes: vec![scope::FILES.into()],
        };
        let session = Session::start(link, SessionRole::Host, principal.try_into().unwrap(), None);
        let mut records = vec![StreamRecord::Open(serde_json::json!({"kind": "synthetic"}))];
        records.extend((0..200).map(|_| StreamRecord::Data(Vec::new())));
        records.push(StreamRecord::Data(b"text".to_vec()));
        records.extend((0..200).map(|_| StreamRecord::End));
        for (sequence, record) in records.into_iter().enumerate() {
            let frame = Frame::new(Lane::Binary, 1, 1, sequence as u64, record.encode().unwrap());
            peer.send(frame, Delivery::Reliable).await.unwrap();
        }
        let incoming = session.accept_stream().await.unwrap();
        let key = (Lane::Binary as u8, 1);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !lock(&session.inner.streams).get(&key).is_some_and(|entry| entry.inbound_done) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        // One data record and one end, whatever else the peer sent.
        assert_eq!(lock(&session.inner.streams)[&key].early.len(), 2);
        let mut stream = incoming.accept(serde_json::json!({})).await.unwrap();
        let mut text = String::new();
        stream.read_to_string(&mut text).await.unwrap();
        assert_eq!(text, "text");
    }
}
