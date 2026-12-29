// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Call control carried in `voice_call_control` envelopes.
//!
//! `media_signal` carries WebRTC offer/answer/candidates *inside* the
//! authenticated Connect session, so voice/video can be negotiated without any
//! signaling server: two (non-trickle) or four (trickle) Iroh messages.

use crate::envelope::{Envelope, MessageType};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallState {
    Invite,
    Ringing,
    Accepted,
    Declined,
    Busy,
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    Offer,
    Answer,
    Candidate,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum CallEvent {
    CallState {
        call_id: String,
        state: CallState,
        #[serde(default)]
        audio: bool,
        #[serde(default)]
        video: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    MuteState {
        call_id: String,
        audio_muted: bool,
        video_muted: bool,
    },
    VideoState {
        call_id: String,
        enabled: bool,
    },
    MediaSignal {
        call_id: String,
        signal: SignalKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sdp: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        candidate: Option<Value>,
    },
}

impl CallEvent {
    pub fn is_valid(&self) -> bool {
        !self.call_id().trim().is_empty()
            && self.call_id().len() <= 128
            && match self {
                Self::MediaSignal { signal, sdp, candidate, .. } => match signal {
                    SignalKind::Candidate => {
                        sdp.as_ref().is_none_or(String::is_empty) && candidate.as_ref().is_none_or(valid_candidate)
                    }
                    SignalKind::Offer | SignalKind::Answer => {
                        sdp.as_ref().is_some_and(|s| s.len() <= 256 * 1024 && !s.trim().is_empty())
                            && candidate.as_ref().is_none_or(Value::is_null)
                    }
                },
                Self::CallState { reason, .. } => reason.as_ref().is_none_or(|r| r.len() <= 512),
                _ => true,
            }
    }

    pub fn call_id(&self) -> &str {
        match self {
            Self::CallState { call_id, .. }
            | Self::MuteState { call_id, .. }
            | Self::VideoState { call_id, .. }
            | Self::MediaSignal { call_id, .. } => call_id,
        }
    }

    pub fn to_envelope(&self) -> Envelope {
        let payload = serde_json::to_value(self).unwrap_or(Value::Null);
        Envelope::new(MessageType::VoiceCallControl, payload)
    }

    /// `None` for call-control events Connect does not model (for example the
    /// server's `readiness` or `stop_tts`); callers keep the raw envelope.
    pub fn from_envelope(envelope: &Envelope) -> Option<Self> {
        if envelope.message_type() != MessageType::VoiceCallControl {
            return None;
        }
        let event: Self = serde_json::from_value(Value::Object(envelope.payload.clone())).ok()?;
        event.is_valid().then_some(event)
    }
}

fn valid_candidate(value: &Value) -> bool {
    let Some(fields) = value.as_object() else { return value.is_null() };
    if fields.get("candidate").and_then(Value::as_str).is_none_or(|v| v.len() > 4096) {
        return false;
    }
    for name in ["sdpMid", "usernameFragment"] {
        if fields.get(name).is_some_and(|v| !v.is_null() && v.as_str().is_none_or(|s| s.len() > 256)) {
            return false;
        }
    }
    if fields.get("sdpMLineIndex").is_some_and(|v| !v.is_null() && v.as_u64().is_none_or(|n| n > 65535)) {
        return false;
    }
    // Bound extensions too, without allocating a second copy of an untrusted value.
    struct Budget(usize);
    impl std::io::Write for Budget {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > self.0 {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "ICE candidate exceeds its bound"));
            }
            self.0 -= bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Budget(8192), value).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_events_round_trip_through_voice_call_control() {
        let invite =
            CallEvent::CallState { call_id: "c1".into(), state: CallState::Invite, audio: true, video: true, reason: None };
        let envelope = invite.to_envelope();
        assert_eq!(envelope.str_field("event"), Some("call_state"));
        assert_eq!(envelope.required_scope(), Some("media"));
        assert_eq!(envelope.additional_required_scope(), None);
        assert_eq!(CallEvent::from_envelope(&envelope), Some(invite));
        let offer =
            CallEvent::MediaSignal { call_id: "c1".into(), signal: SignalKind::Offer, sdp: Some("v=0".into()), candidate: None };
        assert_eq!(CallEvent::from_envelope(&offer.to_envelope()), Some(offer));
        let other = Envelope::new(MessageType::VoiceCallControl, serde_json::json!({"event": "stop_tts"}));
        assert_eq!(CallEvent::from_envelope(&other), None);
    }

    #[test]
    fn candidate_fields_and_extensions_have_finite_bounds() {
        let candidate = |value| CallEvent::MediaSignal {
            call_id: "synthetic-call".into(),
            signal: SignalKind::Candidate,
            sdp: None,
            candidate: Some(value),
        };
        for value in [
            serde_json::json!({"candidate":"","sdpMid":null,"sdpMLineIndex":null}),
            serde_json::json!({"candidate":"candidate:synthetic","sdpMid":"0","sdpMLineIndex":0,"usernameFragment":"synthetic"}),
            serde_json::json!({"candidate":"x".repeat(4096),"sdpMid":"a".repeat(256),"sdpMLineIndex":65535}),
        ] {
            assert!(candidate(value).is_valid());
        }
        for value in [
            serde_json::json!("flat-candidate"),
            serde_json::json!({"sdpMid":"0"}),
            serde_json::json!({"candidate":"x".repeat(4097)}),
            serde_json::json!({"candidate":"synthetic","sdpMLineIndex":-1}),
            serde_json::json!({"candidate":"synthetic","sdpMLineIndex":65536}),
            serde_json::json!({"candidate":"synthetic","sdpMLineIndex":"0"}),
            serde_json::json!({"candidate":"synthetic","sdpMid":true}),
            serde_json::json!({"candidate":"synthetic","usernameFragment":"x".repeat(257)}),
            serde_json::json!({"candidate":"synthetic","extension":"x".repeat(8192)}),
        ] {
            let event = candidate(value);
            assert!(!event.is_valid());
            assert!(CallEvent::from_envelope(&event.to_envelope()).is_none());
        }
    }

    #[test]
    fn media_signal_budgets_cannot_be_bypassed_using_other_signal_fields() {
        let mut event = CallEvent::MediaSignal {
            call_id: "synthetic-call".into(),
            signal: SignalKind::Candidate,
            sdp: Some("x".repeat(256 * 1024)),
            candidate: Some(serde_json::json!({"candidate":"synthetic"})),
        };
        assert!(!event.is_valid());
        if let CallEvent::MediaSignal { signal, sdp, .. } = &mut event {
            *signal = SignalKind::Offer;
            *sdp = Some("synthetic-sdp".into());
        }
        assert!(!event.is_valid());
        assert!(CallEvent::from_envelope(&event.to_envelope()).is_none());
    }

    #[test]
    fn candidate_budget_counts_utf8_and_json_escapes_including_extensions() {
        let mut value = serde_json::json!({"candidate":"synthetic","extension":"\n\"é"});
        let padding = 8192 - serde_json::to_vec(&value).unwrap().len();
        for extra in [0, 1] {
            value["extension"] = Value::String(format!("\n\"é{}", "x".repeat(padding + extra)));
            assert_eq!(serde_json::to_vec(&value).unwrap().len(), 8192 + extra);
            let event = CallEvent::MediaSignal {
                call_id: "synthetic-call".into(),
                signal: SignalKind::Candidate,
                sdp: None,
                candidate: Some(value.clone()),
            };
            assert_eq!(event.is_valid(), extra == 0);
            assert_eq!(CallEvent::from_envelope(&event.to_envelope()).is_some(), extra == 0);
        }
    }

    #[test]
    fn descriptions_require_bounded_nonempty_sdp_and_no_candidate() {
        for signal in [SignalKind::Offer, SignalKind::Answer] {
            let event = |sdp, candidate| CallEvent::MediaSignal { call_id: "synthetic-call".into(), signal, sdp, candidate };
            for sdp in [None, Some(String::new()), Some(" \r\n".into()), Some("x".repeat(256 * 1024 + 1))] {
                assert!(!event(sdp, None).is_valid());
            }
            assert!(event(Some("x".repeat(256 * 1024)), None).is_valid());
            assert!(!event(Some("v=0".into()), Some(serde_json::json!({"candidate":"synthetic"}))).is_valid());
        }
    }
}
