// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The AutoYou Connect wire contract.
//!
//! Frames, lanes, envelopes and the enrollment records are byte-compatible
//! with `the server transport` (protocol 1), so
//! a Connect peer speaks the same language as an AutoYou Iroh host. Connect
//! adds its own records only where the server has none: password/authenticator
//! proofs on the enrollment lane ([`auth`]), the WebRTC identity proof
//! ([`auth::LinkIdentify`]), logical byte streams ([`stream`]) and the
//! shareable connection ticket ([`ticket`]).
//!
//! This crate performs no IO and has no async runtime, so it also builds for
//! `wasm32-unknown-unknown` (Chrome) and every native target.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{ops::Deref, sync::Arc};

pub mod auth;
pub mod ay;
pub mod call;
pub mod desktop;
pub mod enrollment;
pub mod envelope;
pub mod grant;
pub mod identity;
pub mod media;
pub mod ordering;
pub mod pap;
pub mod stream;
pub mod ticket;

pub use envelope::{Envelope, MessageHeader, MessageType};

pub const PAIR_ALPN: &[u8] = b"autoyou/pair/1";
pub const SESSION_ALPN: &[u8] = b"autoyou/session/1";
pub const ROOM_PAIR_ALPN: &[u8] = b"autoyou/room-pair/1";
pub const ROOM_SESSION_ALPN: &[u8] = b"autoyou/room-session/1";
pub const MEDIA_ALPN: &[u8] = b"autoyou/media/1";
pub const MAGIC: [u8; 4] = *b"AYIR";
pub const WIRE_VERSION: u8 = 1;
pub const HEADER_BYTES: usize = 36;
pub const MAX_CONTROL_BYTES: usize = 1024 * 1024;
pub const MAX_BLOCK_BYTES: usize = 64 * 1024;
pub const MAX_IDENTIFIER_BYTES: usize = 512;
/// TLS exporter label and context used by AutoYou Iroh admission.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-AutoYou-session-v1";
pub const EXPORTER_CONTEXT: &[u8] = b"autoyou/admission/1";
/// QUIC reset code for a realtime frame that missed its deadline.
pub const MEDIA_EXPIRED_CODE: u32 = 2;

#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum ProtocolError {
    #[error("unsupported AutoYou protocol")]
    UnsupportedVersion,
    #[error("invalid AutoYou frame")]
    InvalidFrame,
    #[error("unknown AutoYou lane")]
    UnknownLane,
    #[error("frame exceeds the negotiated bound")]
    FrameTooLarge,
    #[error("incomplete AutoYou frame")]
    IncompleteFrame,
    #[error("invalid application envelope")]
    InvalidEnvelope,
    #[error("the invitation has expired")]
    Expired,
    #[error("legacy transport chunks are not Iroh application messages")]
    LegacyChunk,
    #[error("application session is not authorized")]
    NotAuthorized,
    #[error("stale application connection generation")]
    StaleGeneration,
    #[error("application grant is expired or revoked")]
    Revoked,
    #[error("operation is outside the admitted scope")]
    ScopeDenied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
pub enum Lane {
    Enrollment = 1,
    Control = 2,
    Application = 3,
    Http = 4,
    ServerEvents = 5,
    WebSocket = 6,
    Binary = 7,
    Media = 8,
    Input = 9,
}

impl TryFrom<u8> for Lane {
    type Error = ProtocolError;
    fn try_from(value: u8) -> Result<Self, Self::Error> {
        Ok(match value {
            1 => Self::Enrollment,
            2 => Self::Control,
            3 => Self::Application,
            4 => Self::Http,
            5 => Self::ServerEvents,
            6 => Self::WebSocket,
            7 => Self::Binary,
            8 => Self::Media,
            9 => Self::Input,
            _ => return Err(ProtocolError::UnknownLane),
        })
    }
}

impl Lane {
    pub fn max_payload(self) -> usize {
        match self {
            Self::Enrollment | Self::Input => 16 * 1024,
            Self::Media => media::MEDIA_HEADER_BYTES + media::MAX_VIDEO_FRAME_BYTES,
            Self::Binary | Self::Http | Self::WebSocket | Self::ServerEvents => MAX_BLOCK_BYTES,
            _ => MAX_CONTROL_BYTES,
        }
    }

    /// Scope a peer must hold before any frame on this lane is accepted.
    pub fn required_scope(self) -> Option<&'static str> {
        match self {
            Self::Application => Some(scope::CHAT),
            Self::Http | Self::ServerEvents | Self::WebSocket => Some(scope::BROWSER),
            Self::Binary => Some(scope::FILES),
            Self::Media => Some(scope::MEDIA),
            Self::Input => Some(scope::CONTROL),
            Self::Control | Self::Enrollment => None,
        }
    }

    /// Lower is more urgent. QUIC stream priority is `16 - priority`.
    pub fn priority(self) -> u8 {
        match self {
            Self::Enrollment | Self::Control => 0,
            Self::Media | Self::Input => 1,
            Self::Application | Self::ServerEvents => 2,
            Self::Http | Self::WebSocket => 3,
            Self::Binary => 4,
        }
    }

    /// Realtime lanes may drop late frames instead of stalling the session.
    pub fn realtime(self) -> bool {
        matches!(self, Self::Media | Self::Input)
    }
}

/// Grant scopes shared with AutoYou-Server.
pub mod scope {
    pub const CHAT: &str = "chat";
    pub const BROWSER: &str = "browser";
    pub const FILES: &str = "files";
    pub const MEDIA: &str = "media";
    pub const CONTROL: &str = "control";
    pub const PEER: &str = "peer";
    pub const PAIRING: &str = "pairing";
    /// Use the host's internet connection through a shared proxy service.
    pub const PROXY: &str = "proxy";
    /// Invoke safely shared Personal Agent Protocol (Poppy v1.0) agents over the paired channel.
    pub const PAP: &str = "pap";
    /// Every scope a Connect host can grant to a peer.
    pub const CONNECT_ALL: &[&str] = &[CHAT, BROWSER, FILES, MEDIA, CONTROL, PEER, PROXY, PAP];
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameHeader {
    pub lane: Lane,
    pub generation: u64,
    pub stream_id: u64,
    pub sequence: u64,
    pub length: usize,
}

impl FrameHeader {
    pub fn encode(&self) -> Result<[u8; HEADER_BYTES], ProtocolError> {
        if self.length > self.lane.max_payload() {
            return Err(ProtocolError::FrameTooLarge);
        }
        if self.lane == Lane::Input && (self.stream_id != 0 || self.length == 0) {
            return Err(ProtocolError::InvalidFrame);
        }
        let mut bytes = [0u8; HEADER_BYTES];
        bytes[..4].copy_from_slice(&MAGIC);
        bytes[4] = WIRE_VERSION;
        bytes[5] = self.lane as u8;
        // Bytes 6..8 are reserved and must remain zero in protocol 1.
        bytes[8..16].copy_from_slice(&self.generation.to_be_bytes());
        bytes[16..24].copy_from_slice(&self.stream_id.to_be_bytes());
        bytes[24..32].copy_from_slice(&self.sequence.to_be_bytes());
        bytes[32..36].copy_from_slice(&(self.length as u32).to_be_bytes());
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() != HEADER_BYTES {
            return Err(ProtocolError::IncompleteFrame);
        }
        if bytes[..4] != MAGIC || bytes[6..8] != [0, 0] {
            return Err(ProtocolError::InvalidFrame);
        }
        if bytes[4] != WIRE_VERSION {
            return Err(ProtocolError::UnsupportedVersion);
        }
        let lane = Lane::try_from(bytes[5])?;
        let u64_at = |offset: usize| {
            let mut value = [0u8; 8];
            value.copy_from_slice(&bytes[offset..offset + 8]);
            u64::from_be_bytes(value)
        };
        let mut length = [0u8; 4];
        length.copy_from_slice(&bytes[32..36]);
        let header = Self {
            lane,
            generation: u64_at(8),
            stream_id: u64_at(16),
            sequence: u64_at(24),
            length: u32::from_be_bytes(length) as usize,
        };
        if header.length > lane.max_payload() {
            return Err(ProtocolError::FrameTooLarge);
        }
        if lane == Lane::Input && (header.stream_id != 0 || header.length == 0) {
            return Err(ProtocolError::InvalidFrame);
        }
        Ok(header)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub lane: Lane,
    pub generation: u64,
    pub stream_id: u64,
    pub sequence: u64,
    pub payload: Vec<u8>,
}

impl Frame {
    pub fn new(lane: Lane, generation: u64, stream_id: u64, sequence: u64, payload: Vec<u8>) -> Self {
        Self { lane, generation, stream_id, sequence, payload }
    }

    pub fn header(&self) -> FrameHeader {
        FrameHeader {
            lane: self.lane,
            generation: self.generation,
            stream_id: self.stream_id,
            sequence: self.sequence,
            length: self.payload.len(),
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let header = self.header().encode()?;
        let mut bytes = Vec::with_capacity(HEADER_BYTES + self.payload.len());
        bytes.extend_from_slice(&header);
        bytes.extend_from_slice(&self.payload);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() < HEADER_BYTES {
            return Err(ProtocolError::IncompleteFrame);
        }
        let header = FrameHeader::decode(&bytes[..HEADER_BYTES])?;
        if bytes.len() != HEADER_BYTES + header.length {
            return Err(ProtocolError::InvalidFrame);
        }
        Ok(Self {
            lane: header.lane,
            generation: header.generation,
            stream_id: header.stream_id,
            sequence: header.sequence,
            payload: bytes[HEADER_BYTES..].to_vec(),
        })
    }
}

/// Values supplied by the trusted host's enrollment/authorization owner,
/// never by untrusted application headers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub endpoint_id: String,
    pub device_id: String,
    pub owner_id: String,
    pub conversation_id: String,
    pub generation: u64,
    pub authorization_epoch: u64,
    pub expires_at_ms: u64,
    pub scopes: Vec<String>,
}

impl Principal {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.generation == 0
            || self.expires_at_ms == 0
            || [&self.endpoint_id, &self.device_id, &self.owner_id, &self.conversation_id]
                .iter()
                .any(|s| s.is_empty() || s.len() > MAX_IDENTIFIER_BYTES)
            || self.scopes.len() > 32
            || self.scopes.iter().any(|s| s.is_empty() || s.len() > 64)
        {
            return Err(ProtocolError::InvalidEnvelope);
        }
        Ok(())
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// Validated once at the trusted host boundary and immutable thereafter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPrincipal(Arc<Principal>);

impl TryFrom<Principal> for VerifiedPrincipal {
    type Error = ProtocolError;
    fn try_from(mut principal: Principal) -> Result<Self, Self::Error> {
        principal.validate()?;
        principal.scopes.sort();
        principal.scopes.dedup();
        Ok(Self(Arc::new(principal)))
    }
}

impl Deref for VerifiedPrincipal {
    type Target = Principal;
    fn deref(&self) -> &Principal {
        &self.0
    }
}

#[derive(Debug, Clone, Default)]
pub enum Admission {
    #[default]
    AwaitingProof,
    Admitted(VerifiedPrincipal),
    Revoked,
}

impl Admission {
    pub fn admit(&mut self, principal: Principal, authenticated_endpoint: &str) -> Result<(), ProtocolError> {
        if matches!(self, Self::Revoked) {
            return Err(ProtocolError::Revoked);
        }
        let principal: VerifiedPrincipal = principal.try_into()?;
        if principal.endpoint_id != authenticated_endpoint {
            return Err(ProtocolError::NotAuthorized);
        }
        *self = Self::Admitted(principal);
        Ok(())
    }

    pub fn check(&self, frame: &FrameHeader, scope: Option<&str>, now_ms: u64) -> Result<&Principal, ProtocolError> {
        let principal = match self {
            Self::Admitted(principal) => principal,
            Self::Revoked => return Err(ProtocolError::Revoked),
            Self::AwaitingProof => return Err(ProtocolError::NotAuthorized),
        };
        if principal.expires_at_ms <= now_ms {
            return Err(ProtocolError::Revoked);
        }
        if frame.generation != principal.generation {
            return Err(ProtocolError::StaleGeneration);
        }
        if scope.is_some_and(|required| !principal.has_scope(required)) {
            return Err(ProtocolError::ScopeDenied);
        }
        Ok(principal)
    }

    pub fn revoke(&mut self) {
        *self = Self::Revoked;
    }
}

/// Domain-separated, unambiguous binding of the application negotiation to the
/// authenticated connection exporter, endpoints and fresh enrollment challenge.
pub fn transcript_binding(
    exporter: &[u8; 32],
    initiator: &[u8; 32],
    acceptor: &[u8; 32],
    challenge: &[u8; 32],
    protocol: &[u8],
    capabilities: &[u8],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"AutoYou enrollment transcript v1\0");
    for bytes in [exporter.as_slice(), initiator.as_slice(), acceptor.as_slice(), challenge.as_slice(), protocol, capabilities] {
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
    }
    digest.finalize().into()
}

/// Parse an Iroh endpoint id (Ed25519 public key) from its text form.
pub fn endpoint_bytes(value: &str) -> Result<[u8; 32], ProtocolError> {
    if value.is_empty() || value.len() > 128 {
        return Err(ProtocolError::InvalidEnvelope);
    }
    let id: iroh_base::EndpointId = value.parse().map_err(|_| ProtocolError::InvalidEnvelope)?;
    Ok(*id.as_bytes())
}

/// Render 32 public-key bytes as the canonical Iroh endpoint id text.
pub fn endpoint_string(bytes: &[u8; 32]) -> Result<String, ProtocolError> {
    let id = iroh_base::EndpointId::from_bytes(bytes).map_err(|_| ProtocolError::InvalidEnvelope)?;
    Ok(id.to_string())
}

/// Fixed-length constant-time equality for 32-byte proofs.
pub fn proof_eq(left: &[u8], right: &[u8; 32]) -> bool {
    left.len() == 32 && left.iter().zip(right).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

pub fn now_ms() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }
    #[cfg(target_arch = "wasm32")]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn principal() -> Principal {
        Principal {
            endpoint_id: "synthetic-endpoint".into(),
            device_id: "synthetic-device".into(),
            owner_id: "synthetic-owner".into(),
            conversation_id: "synthetic-conversation".into(),
            generation: 7,
            authorization_epoch: 2,
            expires_at_ms: 1000,
            scopes: vec!["chat".into()],
        }
    }

    #[test]
    fn golden_big_endian_frame_matches_autoyou_server_iroh() {
        let frame = Frame::new(Lane::Application, 7, 0, 0, b"ok".to_vec());
        let bytes = frame.encode().unwrap();
        assert_eq!(&bytes[..8], &[65, 89, 73, 82, 1, 3, 0, 0]);
        assert_eq!(&bytes[8..16], &7u64.to_be_bytes());
        assert_eq!(&bytes[32..36], &2u32.to_be_bytes());
        assert_eq!(Frame::decode(&bytes).unwrap(), frame);
    }

    #[test]
    fn oversized_header_is_rejected_before_payload_allocation() {
        let mut bytes = FrameHeader { stream_id: 0, sequence: 0, lane: Lane::Binary, generation: 1, length: 0 }.encode().unwrap();
        bytes[32..].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(FrameHeader::decode(&bytes), Err(ProtocolError::FrameTooLarge));
    }

    #[test]
    fn malformed_or_future_protocol_is_explicit() {
        let frame = Frame::new(Lane::Control, 1, 0, 0, vec![]);
        let mut bytes = frame.encode().unwrap();
        bytes[4] = 2;
        assert_eq!(Frame::decode(&bytes), Err(ProtocolError::UnsupportedVersion));
        bytes[4] = 1;
        bytes[6] = 1;
        assert_eq!(Frame::decode(&bytes), Err(ProtocolError::InvalidFrame));
        bytes[6] = 0;
        bytes[5] = 255;
        assert_eq!(Frame::decode(&bytes), Err(ProtocolError::UnknownLane));
    }

    #[test]
    fn trailing_or_truncated_bytes_are_not_accepted() {
        let frame = Frame::new(Lane::Application, 1, 0, 0, b"payload".to_vec());
        let mut bytes = frame.encode().unwrap();
        assert_eq!(Frame::decode(&bytes[..35]), Err(ProtocolError::IncompleteFrame));
        bytes.push(0);
        assert_eq!(Frame::decode(&bytes), Err(ProtocolError::InvalidFrame));
    }

    #[test]
    fn wrong_endpoint_scope_expiry_and_generation_fail_closed() {
        let mut admission = Admission::default();
        assert_eq!(admission.admit(principal(), "wrong-endpoint"), Err(ProtocolError::NotAuthorized));
        let header = FrameHeader { stream_id: 0, sequence: 0, lane: Lane::Application, generation: 7, length: 0 };
        assert!(matches!(admission.check(&header, None, 500), Err(ProtocolError::NotAuthorized)));
        admission.admit(principal(), "synthetic-endpoint").unwrap();
        assert!(matches!(admission.check(&header, Some("admin"), 500), Err(ProtocolError::ScopeDenied)));
        assert!(matches!(admission.check(&header, None, 1000), Err(ProtocolError::Revoked)));
        assert!(matches!(
            admission.check(&FrameHeader { generation: 6, ..header.clone() }, None, 500),
            Err(ProtocolError::StaleGeneration)
        ));
        admission.revoke();
        assert_eq!(admission.admit(principal(), "synthetic-endpoint"), Err(ProtocolError::Revoked));
    }

    #[test]
    fn transcript_binds_every_component_and_avoids_concatenation_ambiguity() {
        let initial = transcript_binding(&[1; 32], &[2; 32], &[3; 32], &[4; 32], b"pair", b"chat");
        assert_ne!(initial, transcript_binding(&[9; 32], &[2; 32], &[3; 32], &[4; 32], b"pair", b"chat"));
        assert_ne!(initial, transcript_binding(&[1; 32], &[3; 32], &[2; 32], &[4; 32], b"pair", b"chat"));
        assert_ne!(
            transcript_binding(&[1; 32], &[2; 32], &[3; 32], &[4; 32], b"ab", b"c"),
            transcript_binding(&[1; 32], &[2; 32], &[3; 32], &[4; 32], b"a", b"bc")
        );
    }

    #[test]
    fn endpoint_ids_round_trip_through_iroh_text_form() {
        // An Ed25519 public key of the synthetic seed [7; 32] is not needed here:
        // the all-zero point is rejected, a real key text is accepted.
        let key = iroh_base::SecretKey::from_bytes(&[7; 32]).public();
        let text = key.to_string();
        assert_eq!(endpoint_string(&endpoint_bytes(&text).unwrap()).unwrap(), text);
        assert!(endpoint_bytes("not-a-key").is_err());
    }
}
