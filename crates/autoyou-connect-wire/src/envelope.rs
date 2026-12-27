// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The JSON application envelope shared with `shared/datachannel_manager.py`
//! and the AutoYou Iroh hosts. Transport identity never derives authority
//! from the envelope's `user_id`/`session_id` headers.

use crate::{Lane, MAX_CONTROL_BYTES, MAX_IDENTIFIER_BYTES, ProtocolError, scope};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use std::sync::atomic::{AtomicU64, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageType {
    Chat,
    HttpRequest,
    HttpRequestCancel,
    HttpResponse,
    HttpSseStart,
    HttpSseEvent,
    HttpSseEnd,
    HttpStreamOpen,
    HttpStreamData,
    HttpStreamEnd,
    HttpStreamAbort,
    Ping,
    Pong,
    VoiceCallControl,
    RoomBridgeControl,
    PairingControl,
    PeerControl,
    RoomControl,
    RoomChat,
    RoomFederationControl,
    RoomFederationChat,
    Chunk,
    ChunkAck,
    Error,
    HttpWsUpgrade,
    HttpWsData,
    HttpWsClose,
    TransportStreamReceipt,
    TransportStreamProgress,
    BinaryTransferOpen,
    BinaryTransferControl,
    TransportTransferLimits,
    ApplicationDeliveryControl,
}

impl MessageType {
    pub fn lane(self) -> Lane {
        use MessageType::*;
        match self {
            Chat | RoomChat | RoomFederationChat => Lane::Application,
            HttpRequest | HttpResponse | HttpStreamOpen | HttpStreamData | HttpStreamEnd => Lane::Http,
            HttpSseStart | HttpSseEvent | HttpSseEnd => Lane::ServerEvents,
            HttpWsUpgrade | HttpWsData | HttpWsClose => Lane::WebSocket,
            BinaryTransferOpen => Lane::Binary,
            _ => Lane::Control,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageHeader {
    pub message_id: String,
    pub message_type: MessageType,
    pub timestamp: f64,
    #[serde(default)]
    pub session_id: Option<String>,
    #[serde(default)]
    pub user_id: Option<String>,
    #[serde(flatten)]
    pub extensions: Map<String, Value>,
}

impl MessageHeader {
    pub fn validate_native(&self) -> Result<(), ProtocolError> {
        if self.message_id.is_empty()
            || self.message_id.len() > MAX_IDENTIFIER_BYTES
            || !self.timestamp.is_finite()
            || self.timestamp < 0.0
            || self.session_id.as_ref().is_some_and(|s| s.len() > MAX_IDENTIFIER_BYTES)
            || self.user_id.as_ref().is_some_and(|s| s.len() > MAX_IDENTIFIER_BYTES)
        {
            return Err(ProtocolError::InvalidEnvelope);
        }
        if matches!(self.message_type, MessageType::Chunk | MessageType::ChunkAck) {
            return Err(ProtocolError::LegacyChunk);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Envelope {
    pub header: MessageHeader,
    pub payload: Map<String, Value>,
    #[serde(flatten)]
    pub extensions: Map<String, Value>,
}

static NEXT_MESSAGE: AtomicU64 = AtomicU64::new(1);

fn message_id() -> String {
    let counter = NEXT_MESSAGE.fetch_add(1, Ordering::Relaxed);
    format!("ayc-{:x}-{counter:x}", crate::now_ms())
}

impl Envelope {
    /// A fresh envelope. Header identity fields stay empty: authority comes
    /// from the authenticated transport, not from the envelope.
    pub fn new(message_type: MessageType, payload: Value) -> Self {
        let payload = match payload {
            Value::Object(map) => map,
            Value::Null => Map::new(),
            other => {
                let mut map = Map::new();
                map.insert("value".into(), other);
                map
            }
        };
        Self {
            header: MessageHeader {
                message_id: message_id(),
                message_type,
                timestamp: crate::now_ms() as f64 / 1000.0,
                session_id: None,
                user_id: None,
                extensions: Map::new(),
            },
            payload,
            extensions: Map::new(),
        }
    }

    /// `create_chat_message` in `shared/datachannel_manager.py` uses `message`.
    pub fn chat(text: &str) -> Self {
        Self::new(MessageType::Chat, json!({ "message": text }))
    }

    /// The sender measures RTT on its own monotonic clock and reports it.
    pub fn ping(nonce: u64, rtt_ms: Option<f64>) -> Self {
        let mut payload = json!({ "nonce": nonce });
        if let Some(rtt) = rtt_ms {
            payload["rtt_ms"] = json!(rtt);
        }
        Self::new(MessageType::Ping, payload)
    }

    pub fn pong(nonce: u64) -> Self {
        Self::new(MessageType::Pong, json!({ "nonce": nonce }))
    }

    pub fn error(code: &str, message: &str) -> Self {
        Self::new(MessageType::Error, json!({ "code": code, "message": message }))
    }

    pub fn message_type(&self) -> MessageType {
        self.header.message_type
    }

    pub fn lane(&self) -> Lane {
        self.header.message_type.lane()
    }

    pub fn str_field(&self, key: &str) -> Option<&str> {
        self.payload.get(key).and_then(Value::as_str)
    }

    pub fn required_scope(&self) -> Option<&'static str> {
        use MessageType::*;
        match self.header.message_type {
            Chat | RoomChat | RoomFederationChat | ApplicationDeliveryControl => Some(scope::CHAT),
            HttpRequest
            | HttpResponse
            | HttpRequestCancel
            | HttpStreamOpen
            | HttpStreamData
            | HttpStreamEnd
            | HttpStreamAbort
            | HttpSseStart
            | HttpSseEvent
            | HttpSseEnd
            | HttpWsUpgrade
            | HttpWsData
            | HttpWsClose
            | TransportStreamProgress => Some(scope::BROWSER),
            TransportStreamReceipt => {
                if self.payload.get("lane").and_then(Value::as_u64) == Some(Lane::Binary as u64) {
                    Some(scope::FILES)
                } else {
                    Some(scope::BROWSER)
                }
            }
            BinaryTransferOpen | BinaryTransferControl | TransportTransferLimits => Some(scope::FILES),
            VoiceCallControl => Some(scope::MEDIA),
            PairingControl => Some(scope::PAIRING),
            PeerControl => Some(scope::PEER),
            RoomBridgeControl | RoomControl => Some("room"),
            RoomFederationControl => Some("room_federation"),
            Ping | Pong | Error | Chunk | ChunkAck => None,
        }
    }

    /// Physical input carried by call-control needs `control` in addition to
    /// `media`, normalised exactly like the AutoYou hosts so casing or padding
    /// cannot bypass it.
    pub fn additional_required_scope(&self) -> Option<&'static str> {
        match self.header.message_type {
            MessageType::RoomChat => return Some("room"),
            MessageType::RoomFederationChat => return Some("room_federation"),
            MessageType::VoiceCallControl => {}
            _ => return None,
        }
        let event = self.payload.get("event").and_then(Value::as_str)?;
        let event = event.trim_matches(|ch: char| ch.is_whitespace() || ('\u{001c}'..='\u{001f}').contains(&ch)).to_lowercase();
        match event.as_str() {
            "screen_input" | "remote_desktop_control" | "remote_desktop_input" | "remote_desktop_keyboard" | "game_input" => {
                Some(scope::CONTROL)
            }
            _ => None,
        }
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_CONTROL_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        let result: Self = serde_json::from_slice(bytes).map_err(|_| ProtocolError::InvalidEnvelope)?;
        result.validate()?;
        Ok(result)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.header.validate_native()?;
        if self.extensions.get("chunk_info").is_some_and(|value| !value.is_null()) {
            return Err(ProtocolError::LegacyChunk);
        }
        Ok(())
    }

    pub fn to_vec(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| ProtocolError::InvalidEnvelope)?;
        if bytes.len() > MAX_CONTROL_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_envelope_keeps_extensions_and_forged_headers_are_inert() {
        let json = br#"{"header":{"message_id":"synthetic-message","message_type":"chat","timestamp":1.0,"user_id":"forged-owner","future":true},"payload":{"message":"hello"},"future_payload":17}"#;
        let envelope = Envelope::from_slice(json).unwrap();
        assert_eq!(envelope.header.user_id.as_deref(), Some("forged-owner"));
        assert_eq!(envelope.extensions["future_payload"], 17);
        assert_eq!(envelope.str_field("message"), Some("hello"));
        assert_eq!(envelope.required_scope(), Some("chat"));
    }

    #[test]
    fn chunks_cannot_reintroduce_sctp_state() {
        let json = br#"{"header":{"message_id":"synthetic","message_type":"chunk","timestamp":1.0},"payload":{}}"#;
        assert_eq!(Envelope::from_slice(json).unwrap_err(), ProtocolError::LegacyChunk);
    }

    #[test]
    fn physical_input_requires_control_in_addition_to_media() {
        let mut envelope = Envelope::new(MessageType::VoiceCallControl, json!({"event": "\u{001c} GAME_INPUT \t"}));
        assert_eq!(envelope.required_scope(), Some("media"));
        assert_eq!(envelope.additional_required_scope(), Some("control"));
        envelope.payload.insert("event".into(), json!("call_state"));
        assert_eq!(envelope.additional_required_scope(), None);
    }

    #[test]
    fn builders_round_trip() {
        let chat = Envelope::chat("hi");
        let decoded = Envelope::from_slice(&chat.to_vec().unwrap()).unwrap();
        assert_eq!(decoded.message_type(), MessageType::Chat);
        assert_eq!(decoded.lane(), Lane::Application);
        let ping = Envelope::ping(9, Some(12.5));
        assert_eq!(ping.payload["rtt_ms"], 12.5);
    }
}
