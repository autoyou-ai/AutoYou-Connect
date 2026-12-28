// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Failed-proof back-off. Each peer key gets three free attempts, then an
//! exponentially growing lockout (capped at 15 minutes). A global budget stops
//! an attacker that rotates endpoint keys.

use std::collections::HashMap;
use std::time::{Duration, Instant};

const FREE_ATTEMPTS: u32 = 3;
const MAX_LOCKOUT: Duration = Duration::from_secs(15 * 60);
const GLOBAL_WINDOW: Duration = Duration::from_secs(60);
const GLOBAL_FAILURES: u32 = 30;
const MAX_TRACKED: usize = 4096;

#[derive(Default)]
pub struct AttemptLimiter {
    peers: HashMap<String, (u32, Option<Instant>)>,
    global: Vec<Instant>,
}

impl AttemptLimiter {
    /// `Err(ms)` while the peer (or everyone) must wait.
    pub fn check(&mut self, peer: &str) -> Result<(), u64> {
        let now = Instant::now();
        self.global.retain(|at| now.duration_since(*at) < GLOBAL_WINDOW);
        if self.global.len() as u32 >= GLOBAL_FAILURES {
            let oldest = self.global.first().copied().unwrap_or(now);
            return Err(GLOBAL_WINDOW.saturating_sub(now.duration_since(oldest)).as_millis() as u64 + 1);
        }
        self.check_known(peer)
    }

    /// A pinned endpoint still has its individual backoff.
    pub fn check_known(&self, peer: &str) -> Result<(), u64> {
        let now = Instant::now();
        match self.peers.get(peer) {
            Some((_, Some(until))) if *until > now => Err(until.duration_since(now).as_millis() as u64 + 1),
            _ => Ok(()),
        }
    }

    pub fn failed(&mut self, peer: &str) {
        let now = Instant::now();
        if self.global.len() < GLOBAL_FAILURES as usize {
            self.global.push(now);
        }
        if self.peers.len() >= MAX_TRACKED && !self.peers.contains_key(peer) {
            self.peers.retain(|_, (_, until)| until.is_some_and(|u| u > now));
        }
        let entry = self.peers.entry(peer.to_string()).or_insert((0, None));
        entry.0 = entry.0.saturating_add(1);
        if entry.0 >= FREE_ATTEMPTS {
            let exponent = (entry.0 - FREE_ATTEMPTS).min(10);
            let lockout = Duration::from_secs(1u64 << exponent).min(MAX_LOCKOUT);
            entry.1 = Some(now + lockout);
        }
    }

    pub fn succeeded(&mut self, peer: &str) {
        self.peers.remove(peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_after_free_attempts_and_success_resets() {
        let mut limiter = AttemptLimiter::default();
        for _ in 0..2 {
            assert!(limiter.check("peer").is_ok());
            limiter.failed("peer");
        }
        assert!(limiter.check("peer").is_ok());
        limiter.failed("peer");
        assert!(limiter.check("peer").is_err());
        assert!(limiter.check("other").is_ok());
        limiter.succeeded("peer");
        assert!(limiter.check("peer").is_ok());
    }

    #[test]
    fn rotating_keys_hits_the_global_budget() {
        let mut limiter = AttemptLimiter::default();
        for index in 0..GLOBAL_FAILURES {
            limiter.failed(&format!("peer-{index}"));
        }
        assert!(limiter.check("fresh-peer").is_err());
        assert!(limiter.check_known("paired").is_ok());
        for _ in 0..FREE_ATTEMPTS {
            limiter.failed("paired");
        }
        assert!(limiter.check_known("paired").is_err());
    }
}
