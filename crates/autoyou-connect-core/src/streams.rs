// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Logical byte streams. A [`ConnectStream`] is an ordinary `AsyncRead +
//! AsyncWrite` socket for the application (hyper, `copy_bidirectional`, a
//! TLS client...). Two pump tasks move its bytes as `Data` records with
//! credit-based flow control, so a slow reader never makes the sender buffer
//! without bound.

use autoyou_connect_wire::{Lane, stream::INITIAL_WINDOW};
use serde_json::Value;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};
use tokio::sync::{Notify, mpsc, oneshot};

/// Bytes buffered between the application and the pumps in each direction.
pub(crate) const BRIDGE_BYTES: usize = 512 * 1024;
/// Return credit after this many bytes were consumed by the application.
pub(crate) const CREDIT_BATCH: u64 = INITIAL_WINDOW / 4;

pub(crate) enum Inbound {
    Data(Vec<u8>),
    End,
    Abort,
}

/// Shared between the reader task (which grants credit) and the outbound
/// pump (which spends it).
pub(crate) struct Credit {
    pub available: AtomicU64,
    pub notify: Notify,
    pub aborted: AtomicBool,
}

impl Credit {
    pub fn new() -> Arc<Self> {
        Arc::new(Self { available: AtomicU64::new(INITIAL_WINDOW), notify: Notify::new(), aborted: AtomicBool::new(false) })
    }

    pub fn grant(&self, bytes: u64) {
        self.available.fetch_add(bytes, Ordering::AcqRel);
        self.notify.notify_one();
    }

    pub fn abort(&self) {
        self.aborted.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    /// Wait for at least one byte of credit; `None` once aborted.
    pub async fn wait(&self) -> Option<u64> {
        loop {
            if self.aborted.load(Ordering::Acquire) {
                return None;
            }
            let available = self.available.load(Ordering::Acquire);
            if available > 0 {
                return Some(available);
            }
            self.notify.notified().await;
        }
    }

    pub fn spend(&self, bytes: u64) {
        self.available.fetch_sub(bytes, Ordering::AcqRel);
    }
}

/// Per-stream state the session keeps in its table.
pub(crate) struct StreamEntry {
    pub inbound: Option<mpsc::UnboundedSender<Inbound>>,
    pub credit: Arc<Credit>,
    pub accept: Option<oneshot::Sender<Result<Value, String>>>,
    /// Bytes received but not yet consumed by the application.
    pub unconsumed: Arc<AtomicU64>,
    pub inbound_done: bool,
    pub outbound_done: bool,
    /// Inbound records that arrived before the application accepted.
    pub early: Vec<Inbound>,
}

impl StreamEntry {
    pub fn new() -> Self {
        Self {
            inbound: None,
            credit: Credit::new(),
            accept: None,
            unconsumed: Arc::new(AtomicU64::new(0)),
            inbound_done: false,
            outbound_done: false,
            early: Vec::new(),
        }
    }
}

/// A full-duplex byte stream inside a Connect session.
pub struct ConnectStream {
    pub(crate) io: DuplexStream,
    pub(crate) lane: Lane,
    pub(crate) id: u64,
    pub(crate) metadata: Value,
}

impl ConnectStream {
    pub fn lane(&self) -> Lane {
        self.lane
    }
    pub fn id(&self) -> u64 {
        self.id
    }
    /// The opener's metadata (incoming) or the acceptor's reply (outgoing).
    pub fn metadata(&self) -> &Value {
        &self.metadata
    }
}

impl std::fmt::Debug for ConnectStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectStream").field("lane", &self.lane).field("id", &self.id).finish()
    }
}

impl AsyncRead for ConnectStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for ConnectStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
