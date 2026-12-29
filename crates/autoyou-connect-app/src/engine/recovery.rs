// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! One pending outgoing connection per computer. Reserve the slot before
//! spawning work. Disconnect, Leave and a role change invalidate the slot
//! and wake the task, even if it hasn't polled the transport yet.

use super::{ApiError, Engine, NEEDS_JOIN_ROLE, lock};
use autoyou_connect::{Credentials, NodeError, PeerSession, core::SessionRole};
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc, time::Instant};
use tokio::sync::Notify;

pub(super) type Pending = HashMap<String, Arc<Notify>>;

pub(super) struct Attempt {
    engine: Arc<Engine>,
    pub(super) host: String,
    pub(super) stop: Arc<Notify>,
}

pub(super) fn cancelled() -> ApiError {
    ApiError::new("cancelled", "Connection stopped.")
}

impl Attempt {
    pub(super) fn current(&self, pending: &Pending) -> bool {
        pending.get(&self.host).is_some_and(|stop| Arc::ptr_eq(stop, &self.stop))
    }

    pub(super) async fn run(
        self,
        dial: impl Future<Output = Result<PeerSession, NodeError>>,
        reconnect: bool,
    ) -> Result<Value, ApiError> {
        let result = tokio::select! {
            biased;
            _ = self.stop.notified() => return Err(cancelled()),
            result = dial => result,
        };
        // The dial can finish at the same instant as Disconnect. Serialize
        // installation and unpausing with the user's decision, never the I/O.
        let mut pending = lock(&self.engine.joining);
        if !self.current(&pending) || !self.engine.settings().joins_outgoing() {
            if let Ok(peer) = result {
                peer.close("connection cancelled");
            }
            return Err(cancelled());
        }
        pending.remove(&self.host);
        match result {
            Ok(peer) => {
                if let Err(error) = self.engine.resume_host(&self.host) {
                    peer.close("could not resume");
                    return Err(error);
                }
                let session = self.engine.add(peer);
                Ok(json!({"conversation": self.host, "session": session}))
            }
            Err(error) => {
                let error: ApiError = error.into();
                if reconnect {
                    self.engine.mark_failure(&self.host, &error);
                }
                Err(error)
            }
        }
    }
}

impl Drop for Attempt {
    fn drop(&mut self) {
        // An aborted UI request must release its slot without deleting a
        // replacement attempt to the same computer.
        let mut pending = lock(&self.engine.joining);
        if self.current(&pending) {
            pending.remove(&self.host);
            self.engine.emit(json!({"type":"state"}));
        }
    }
}

impl Engine {
    pub(super) fn resume_host(&self, host: &str) -> Result<(), ApiError> {
        if self.settings().paused_hosts.contains(host) {
            self.update_settings(|s| {
                s.paused_hosts.remove(host);
            })?;
        }
        Ok(())
    }

    pub(super) fn reserve(self: &Arc<Self>, pending: &mut Pending, host: &str) -> Result<Attempt, ApiError> {
        if !self.settings().joins_outgoing() {
            return Err(ApiError::invalid(NEEDS_JOIN_ROLE));
        }
        if pending.contains_key(host) {
            return Err(ApiError::new("connecting", "Already connecting to this device."));
        }
        let stop = Arc::new(Notify::new());
        pending.insert(host.to_string(), stop.clone());
        self.emit(json!({"type":"state"}));
        Ok(Attempt { engine: self.clone(), host: host.to_string(), stop })
    }

    pub(super) fn joined(&self, host: &str) -> bool {
        lock(&self.sessions).values().any(|live| live.role == SessionRole::Client && live.remote == host)
    }

    pub(super) fn reconnect_due(self: &Arc<Self>) {
        let mut work = Vec::new();
        let mut pending = lock(&self.joining);
        let settings = self.settings();
        if !settings.joins_outgoing() {
            return;
        }
        let now = Instant::now();
        for (host, _) in self.node.client().hosts() {
            if settings.paused_hosts.contains(&host) || pending.contains_key(&host) || self.joined(&host) {
                continue;
            }
            if lock(&self.statuses).get(&host).is_some_and(|s| s.status != "offline" || s.next_at > now) {
                continue;
            }
            let Ok(attempt) = self.reserve(&mut pending, &host) else { continue };
            work.push((host, attempt));
        }
        drop(pending);
        for (host, attempt) in work {
            let engine = self.clone();
            tokio::spawn(async move {
                let _ = attempt.run(engine.node.reconnect(&host, &Credentials::none()), true).await;
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoyou_connect::{IrohConfig, NetworkMode};

    #[tokio::test]
    async fn queued_work_cannot_dial_after_pause_or_release_a_new_attempt() {
        let root = std::env::var_os("AUTOYOU_TEST_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("ayc-queue-{}", super::super::new_transfer_id()));
        let config = IrohConfig { mode: NetworkMode::Loopback, ..IrohConfig::default() };
        let platform = crate::Platform { shell: "test", calls_in_browser: false, os: "test" };
        let engine = crate::start(Some(root.clone()), Some(config), platform, true).await.unwrap();
        let reserve = || engine.reserve(&mut lock(&engine.joining), "synthetic-host");
        let old = reserve().unwrap();
        engine.pause("synthetic-host").unwrap();
        let replacement = reserve().unwrap();
        let result = old.run(async { panic!("cancelled work must never dial") }, true).await;
        assert_eq!(result.unwrap_err().code, "cancelled");
        assert!(replacement.current(&lock(&engine.joining)));
        drop(replacement);
        assert!(lock(&engine.joining).is_empty());
        assert!(engine.settings().paused_hosts.contains("synthetic-host"));
        engine.node.shutdown().await;
        let _ = std::fs::remove_dir_all(root);
    }
}
