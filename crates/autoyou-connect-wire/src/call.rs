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
        let valid = !event.call_id().is_empty()
            && event.call_id().len() <= 128
            && match &event {
                Self::MediaSignal { sdp, .. } => sdp.as_ref().is_none_or(|s| s.len() <= 256 * 1024),
                Self::CallState { reason, .. } => reason.as_ref().is_none_or(|r| r.len() <= 512),
                _ => true,
            };
        valid.then_some(event)
    }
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
}
