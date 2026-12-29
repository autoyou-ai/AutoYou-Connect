// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
//! Bounded call handoff from the native engine to a newly opened browser.
use autoyou_connect::wire::call::{CallEvent, CallState, SignalKind};
use serde_json::Value;
use std::{
    collections::{HashMap, VecDeque},
    time::{Duration, Instant},
};

const SESSIONS: usize = 64;
const CANDIDATES: usize = 60; // Leave room for SDP and the invitation in the 64-event handoff.
const EARLY_TTL: Duration = Duration::from_secs(30);

struct Handoff {
    call_id: String,
    rows: Vec<Value>,
    // Only an offer or invitation can keep the slot. Extra ICE never extends this deadline.
    unclaimed_until: Option<Instant>,
}

#[derive(Default)]
pub(crate) struct Cache {
    pending: HashMap<u64, Handoff>,
    finished: VecDeque<(Instant, u64, String)>,
}

fn terminal(call: &CallEvent) -> bool {
    matches!(call, CallEvent::CallState { state: CallState::Declined | CallState::Busy | CallState::Ended, .. })
}

impl Cache {
    pub(crate) fn remove(&mut self, session: &u64) {
        self.pending.remove(session);
    }
    pub(crate) fn iter(&mut self) -> impl Iterator<Item = (&u64, &Vec<Value>)> {
        self.prune(Instant::now());
        self.pending.iter().map(|(id, handoff)| (id, &handoff.rows))
    }

    fn prune(&mut self, now: Instant) {
        while self.finished.front().is_some_and(|(until, _, _)| *until <= now) {
            self.finished.pop_front();
        }
        self.pending.retain(|_, entry| entry.unclaimed_until.is_none_or(|until| until > now));
    }

    fn is_finished(&self, session: u64, call_id: &str) -> bool {
        self.finished.iter().any(|(_, id, key)| *id == session && key == call_id)
    }

    pub(crate) fn can_answer(&mut self, session: u64, call_id: &str) -> bool {
        self.prune(Instant::now());
        !self.is_finished(session, call_id)
            && self
                .pending
                .get(&session)
                .is_some_and(|entry| entry.call_id == call_id && entry.rows.iter().any(|v| v["state"] == "invite"))
    }

    fn retire(&mut self, session: u64, call: &CallEvent, now: Instant) {
        if self.pending.get(&session).is_some_and(|entry| entry.call_id == call.call_id()) {
            self.pending.remove(&session);
        }
        if terminal(call) {
            self.finished.push_back((now + Duration::from_secs(300), session, call.call_id().to_owned()));
            while self.finished.len() > 256 {
                self.finished.pop_front();
            }
        }
    }

    /// Local cleanup may be repeated by different windows. Never revive a finished call.
    pub(crate) fn local(&mut self, session: u64, call: &CallEvent) -> bool {
        let now = Instant::now();
        self.prune(now);
        if self.is_finished(session, call.call_id()) {
            return terminal(call);
        }
        if terminal(call) || matches!(call, CallEvent::CallState { state: CallState::Accepted, .. }) {
            self.retire(session, call, now);
        }
        true
    }

    pub(crate) fn update(&mut self, session: u64, call: &CallEvent, value: &Value) -> bool {
        self.at(session, call, value, Instant::now())
    }

    fn at(&mut self, session: u64, call: &CallEvent, value: &Value, now: Instant) -> bool {
        self.prune(now);
        if self.is_finished(session, call.call_id()) {
            return false;
        }
        if terminal(call) || matches!(call, CallEvent::CallState { state: CallState::Accepted, .. }) {
            self.retire(session, call, now);
            return true;
        }
        if !matches!(call, CallEvent::CallState { state: CallState::Invite, .. } | CallEvent::MediaSignal { .. }) {
            return true;
        }
        if matches!(call, CallEvent::MediaSignal { signal: SignalKind::Candidate, .. }) && value["candidate"].is_null() {
            return true;
        }
        let incoming = matches!(
            call,
            CallEvent::CallState { state: CallState::Invite, .. } | CallEvent::MediaSignal { signal: SignalKind::Offer, .. }
        );
        if let Some(entry) = self.pending.get(&session) {
            if entry.call_id != call.call_id() {
                if !incoming || entry.unclaimed_until.is_none() {
                    return true;
                }
                self.pending.remove(&session);
            }
        } else if self.pending.len() >= SESSIONS {
            if !incoming {
                return true;
            }
            let oldest = self.pending.iter().filter_map(|(&id, entry)| entry.unclaimed_until.map(|until| (until, id))).min();
            let Some((_, id)) = oldest else {
                return true;
            };
            self.pending.remove(&id);
        }
        let entry = self.pending.entry(session).or_insert_with(|| Handoff {
            call_id: call.call_id().to_owned(),
            rows: Vec::new(),
            unclaimed_until: Some(now + EARLY_TTL),
        });
        if incoming {
            entry.unclaimed_until = None;
        }
        let rows = &mut entry.rows;
        if matches!(call, CallEvent::MediaSignal { signal: SignalKind::Candidate, .. }) {
            if rows.iter().filter(|v| v["signal"] == "candidate").count() >= CANDIDATES || rows.contains(value) {
                return true;
            }
        } else {
            // A repeated SDP or invitation replaces its prior value, never the candidate budget.
            rows.retain(|v| v["event"] != value["event"] || v["signal"] != value["signal"]);
        }
        if rows.len() < 64 {
            rows.push(value.clone());
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn signal(id: &str, kind: SignalKind, candidate: usize) -> CallEvent {
        CallEvent::MediaSignal {
            call_id: id.into(),
            signal: kind,
            sdp: (kind != SignalKind::Candidate).then(|| "synthetic-sdp".into()),
            candidate: (kind == SignalKind::Candidate).then(|| json!({"candidate":format!("synthetic-{candidate}")})),
        }
    }
    fn add(cache: &mut Cache, session: u64, call: CallEvent) {
        let value = serde_json::to_value(&call).unwrap();
        cache.update(session, &call, &value);
    }
    fn state(id: &str, state: CallState) -> CallEvent {
        CallEvent::CallState { call_id: id.into(), state, audio: true, video: false, reason: None }
    }
    #[test]
    fn early_ice_cannot_displace_sdp_or_invitation_and_duplicates_do_not_grow() {
        let mut cache = Cache::default();
        for n in 0..1000 {
            add(&mut cache, 1, signal("synthetic", SignalKind::Candidate, n));
        }
        for _ in 0..100 {
            add(&mut cache, 1, signal("synthetic", SignalKind::Offer, 0));
            add(&mut cache, 1, signal("synthetic", SignalKind::Answer, 0));
            add(&mut cache, 1, state("synthetic", CallState::Invite));
        }
        let rows = &cache.pending[&1].rows;
        assert_eq!(rows.len(), CANDIDATES + 3);
        assert_eq!(rows.iter().filter(|v| v["signal"] == "offer").count(), 1);
        assert_eq!(rows.iter().filter(|v| v["signal"] == "answer").count(), 1);
        assert_eq!(rows.iter().filter(|v| v["state"] == "invite").count(), 1);
    }
    #[test]
    fn stale_control_cannot_retire_another_call_and_new_offer_drops_only_unclaimed_ice() {
        let mut cache = Cache::default();
        add(&mut cache, 1, signal("old", SignalKind::Candidate, 1));
        add(&mut cache, 1, signal("current", SignalKind::Offer, 0));
        add(&mut cache, 1, state("old", CallState::Ended));
        add(&mut cache, 1, signal("old", SignalKind::Candidate, 2));
        assert_eq!(cache.pending[&1].rows.len(), 1);
        assert_eq!(cache.pending[&1].rows[0]["call_id"], "current");
        add(&mut cache, 1, state("current", CallState::Ended));
        assert!(!cache.pending.contains_key(&1));
    }
    #[test]
    fn session_budget_never_evicts_an_existing_invitation() {
        let mut cache = Cache::default();
        for n in 0..1000 {
            add(&mut cache, n, state("synthetic", CallState::Invite));
        }
        assert_eq!(cache.pending.len(), SESSIONS);
        assert!(cache.pending.contains_key(&0));
    }
    #[test]
    fn unclaimed_signals_give_way_to_real_calls_and_never_extend_the_deadline() {
        let mut cache = Cache::default();
        let now = Instant::now();
        let mut push = |session, kind, seconds| {
            let call = signal("early", kind, 0);
            assert!(cache.at(session, &call, &serde_json::to_value(&call).unwrap(), now + Duration::from_secs(seconds)));
        };
        push(0, SignalKind::Answer, 0);
        for n in 1..SESSIONS as u64 {
            push(n, SignalKind::Candidate, 1);
        }
        push(1, SignalKind::Answer, 29);
        assert_eq!(cache.pending.len(), SESSIONS);
        add(&mut cache, 100, state("ringing", CallState::Invite));
        assert!(!cache.pending.contains_key(&0));
        assert!(cache.can_answer(100, "ringing"));
        assert_eq!(cache.pending.len(), SESSIONS);
        cache.prune(now + Duration::from_secs(31));
        assert_eq!(cache.pending.len(), 1);
        assert!(cache.can_answer(100, "ringing"));
    }
    #[test]
    fn browser_answer_requires_the_exact_pending_invitation() {
        let mut cache = Cache::default();
        add(&mut cache, 1, signal("orphan", SignalKind::Answer, 0));
        assert!(!cache.can_answer(1, "orphan"));
        add(&mut cache, 1, state("current", CallState::Invite));
        assert!(cache.can_answer(1, "current"));
        assert!(!cache.can_answer(1, "orphan"));
        assert!(!cache.can_answer(2, "current"));
        assert!(cache.local(1, &state("orphan", CallState::Ended)));
        assert!(cache.can_answer(1, "current"));
        assert!(cache.local(1, &state("current", CallState::Accepted)));
        assert!(!cache.can_answer(1, "current"));
        assert!(cache.local(1, &signal("current", SignalKind::Candidate, 1)));
        add(&mut cache, 1, signal("current", SignalKind::Candidate, 2));
        assert!(!cache.can_answer(1, "current"));
        cache.remove(&1);
        assert!(!cache.can_answer(1, "current"));
    }
    #[test]
    fn remote_end_blocks_local_control_and_media_but_allows_cleanup() {
        let mut cache = Cache::default();
        add(&mut cache, 1, state("old", CallState::Ended));
        for kind in [SignalKind::Offer, SignalKind::Answer, SignalKind::Candidate] {
            assert!(!cache.local(1, &signal("old", kind, 1)));
        }
        assert!(!cache.local(1, &state("old", CallState::Accepted)));
        assert!(cache.local(1, &state("old", CallState::Ended)));
        assert!(cache.local(1, &state("old", CallState::Declined)));
        assert_eq!(cache.finished.len(), 1);
        assert!(cache.local(2, &state("old", CallState::Invite)));
        assert!(cache.local(1, &state("new", CallState::Invite)));
    }
    #[test]
    fn local_retirement_survives_browser_reopen_and_history_is_bounded_and_expires() {
        let mut cache = Cache::default();
        let end = state("synthetic-ended", CallState::Ended);
        cache.local(1, &end);
        cache.remove(&1);
        let offer = signal("synthetic-ended", SignalKind::Offer, 0);
        let value = serde_json::to_value(&offer).unwrap();
        assert!(!cache.update(1, &offer, &value));
        for n in 0..1000 {
            cache.local(n + 2, &end);
        }
        assert_eq!(cache.finished.len(), 256);
        let later = Instant::now() + Duration::from_secs(301);
        assert!(cache.at(1001, &offer, &value, later));
        assert!(cache.finished.is_empty());
    }
    #[test]
    fn accepting_does_not_block_live_candidates() {
        let mut cache = Cache::default();
        add(&mut cache, 1, signal("synthetic", SignalKind::Offer, 0));
        cache.local(1, &state("synthetic", CallState::Accepted));
        let call = signal("synthetic", SignalKind::Candidate, 1);
        assert!(cache.update(1, &call, &serde_json::to_value(&call).unwrap()));
    }
    #[test]
    fn repeated_local_termination_cannot_evict_another_finished_call() {
        let mut cache = Cache::default();
        cache.local(1, &state("first", CallState::Ended));
        let first_expiry = cache.finished.front().unwrap().0;
        for _ in 0..1000 {
            cache.local(2, &state("second", CallState::Ended));
        }
        assert_eq!(cache.finished.len(), 2);
        assert_eq!(cache.finished.front().unwrap().0, first_expiry);
        let replay = signal("first", SignalKind::Offer, 0);
        assert!(!cache.update(1, &replay, &serde_json::to_value(&replay).unwrap()));
    }
}
