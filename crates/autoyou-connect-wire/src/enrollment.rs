// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Enrollment records, byte-compatible with the server transport.
//!
//! `Redeem -> Challenge -> Confirm -> Ready`. The challenge binds the routing
//! identity to the connection exporter; it is a confirmation, not a grant.
//! Connect's password/authenticator records ([`crate::auth::AuthMessage`])
//! travel on the same lane and are told apart by [`Record::parse`].

use crate::auth::AuthMessage;
use crate::{PAIR_ALPN, ProtocolError, ROOM_PAIR_ALPN, ROOM_SESSION_ALPN, SESSION_ALPN, transcript_binding};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const MAX_ENROLLMENT_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub initiator_endpoint: String,
    pub acceptor_endpoint: String,
    pub nonce: Vec<u8>,
    pub generation: u64,
    pub authorization_epoch: u64,
    pub expires_at_ms: u64,
    pub scopes: Vec<String>,
    pub capabilities: Map<String, Value>,
}

impl Challenge {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.nonce.len() != 32
            || self.generation == 0
            || self.expires_at_ms == 0
            || [&self.initiator_endpoint, &self.acceptor_endpoint].iter().any(|s| s.is_empty() || s.len() > 128)
            || self.scopes.len() > 32
            || self.scopes.iter().any(|s| s.is_empty() || s.len() > 64)
            || self.capabilities.contains_key("_grant")
            || self.capabilities.len() > 64
            || serde_json::to_vec(&self.capabilities).map_err(|_| ProtocolError::InvalidEnvelope)?.len() > 8192
        {
            return Err(ProtocolError::InvalidEnvelope);
        }
        let mut scopes = self.scopes.clone();
        scopes.sort();
        scopes.dedup();
        if scopes.len() != self.scopes.len() {
            return Err(ProtocolError::InvalidEnvelope);
        }
        Ok(())
    }

    pub fn binding_for_alpn(
        &self,
        exporter: &[u8; 32],
        initiator: &[u8; 32],
        acceptor: &[u8; 32],
        alpn: &[u8],
    ) -> Result<[u8; 32], ProtocolError> {
        if ![PAIR_ALPN, SESSION_ALPN, ROOM_PAIR_ALPN, ROOM_SESSION_ALPN].contains(&alpn) {
            return Err(ProtocolError::UnsupportedVersion);
        }
        self.validate()?;
        let mut capabilities = self.capabilities.clone();
        let mut scopes = self.scopes.clone();
        scopes.sort();
        capabilities.insert("_grant".into(), serde_json::json!({"scopes": scopes, "expires_at_ms": self.expires_at_ms}));
        // Desktop dependencies enable insertion-ordered JSON maps. Proof bytes
        // must keep the native server's recursively sorted object contract.
        let mut capabilities = Value::Object(capabilities);
        capabilities.sort_all_objects();
        let capabilities = serde_json::to_vec(&capabilities).map_err(|_| ProtocolError::InvalidEnvelope)?;
        let mut protocol = alpn.to_vec();
        protocol.extend_from_slice(&self.generation.to_be_bytes());
        protocol.extend_from_slice(&self.authorization_epoch.to_be_bytes());
        let nonce: &[u8; 32] = self.nonce.as_slice().try_into().map_err(|_| ProtocolError::InvalidEnvelope)?;
        Ok(transcript_binding(exporter, initiator, acceptor, nonce, &protocol, &capabilities))
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Redeem,
    Challenge,
    Confirm,
    Ready,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub version: u8,
    pub kind: Kind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub challenge: Option<Challenge>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<Vec<u8>>,
}

impl Message {
    pub fn redeem(secret: &[u8; 32]) -> Self {
        Self { version: 1, kind: Kind::Redeem, challenge: None, binding: Some(secret.to_vec()) }
    }
    pub fn challenge(challenge: Challenge) -> Self {
        Self { version: 1, kind: Kind::Challenge, challenge: Some(challenge), binding: None }
    }
    pub fn confirm(digest: &[u8; 32]) -> Self {
        Self { version: 1, kind: Kind::Confirm, challenge: None, binding: Some(digest.to_vec()) }
    }
    pub fn ready(digest: &[u8; 32]) -> Self {
        Self { version: 1, kind: Kind::Ready, challenge: None, binding: Some(digest.to_vec()) }
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.version != 1 {
            return Err(ProtocolError::UnsupportedVersion);
        }
        match self.kind {
            Kind::Challenge if self.binding.is_none() => {
                self.challenge.as_ref().ok_or(ProtocolError::InvalidEnvelope)?.validate()
            }
            Kind::Redeem | Kind::Confirm | Kind::Ready
                if self.challenge.is_none() && self.binding.as_ref().is_some_and(|b| b.len() == 32) =>
            {
                Ok(())
            }
            _ => Err(ProtocolError::InvalidEnvelope),
        }
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_ENROLLMENT_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| ProtocolError::InvalidEnvelope)?;
        value.validate()?;
        Ok(value)
    }

    pub fn to_vec(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| ProtocolError::InvalidEnvelope)?;
        if bytes.len() > MAX_ENROLLMENT_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        Ok(bytes)
    }
}

/// Anything that can arrive on the enrollment lane.
#[derive(Debug, Clone, PartialEq)]
pub enum Record {
    Enrollment(Message),
    Auth(AuthMessage),
}

impl Record {
    pub fn parse(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_ENROLLMENT_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        let value: Value = serde_json::from_slice(bytes).map_err(|_| ProtocolError::InvalidEnvelope)?;
        match value.get("kind").and_then(Value::as_str) {
            Some("redeem" | "challenge" | "confirm" | "ready") => Ok(Self::Enrollment(Message::from_slice(bytes)?)),
            Some(_) => Ok(Self::Auth(AuthMessage::from_slice(bytes)?)),
            None => Err(ProtocolError::InvalidEnvelope),
        }
    }

    pub fn to_vec(&self) -> Result<Vec<u8>, ProtocolError> {
        match self {
            Self::Enrollment(message) => message.to_vec(),
            Self::Auth(message) => message.to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge() -> Challenge {
        Challenge {
            initiator_endpoint: "synthetic-initiator".into(),
            acceptor_endpoint: "synthetic-acceptor".into(),
            nonce: vec![3; 32],
            generation: 7,
            authorization_epoch: 2,
            expires_at_ms: 1000,
            scopes: vec!["chat".into()],
            capabilities: Map::new(),
        }
    }

    #[test]
    fn fixed_native_server_bindings_survive_desktop_json_features() {
        let reference: Value =
            serde_json::from_str(include_str!("../tests/fixtures/enrollment_binding_server_v82.json")).unwrap();
        let challenge: Challenge = serde_json::from_value(reference["challenge"].clone()).unwrap();
        let exporter: [u8; 32] = serde_json::from_value(reference["exporter"].clone()).unwrap();
        let initiator = crate::endpoint_bytes(&challenge.initiator_endpoint).unwrap();
        let acceptor = crate::endpoint_bytes(&challenge.acceptor_endpoint).unwrap();
        for case in reference["cases"].as_array().unwrap() {
            let expected: [u8; 32] = serde_json::from_value(case["binding"].clone()).unwrap();
            let actual =
                challenge.binding_for_alpn(&exporter, &initiator, &acceptor, case["alpn"].as_str().unwrap().as_bytes()).unwrap();
            assert_eq!(actual, expected, "{}", case["alpn"]);
        }
    }

    #[test]
    fn grant_fields_and_exporter_are_bound() {
        let original = challenge();
        let expected = original.binding_for_alpn(&[1; 32], &[2; 32], &[3; 32], SESSION_ALPN).unwrap();
        let mut changed = original.clone();
        changed.generation += 1;
        assert_ne!(changed.binding_for_alpn(&[1; 32], &[2; 32], &[3; 32], SESSION_ALPN).unwrap(), expected);
        changed = original.clone();
        changed.scopes.push("control".into());
        assert_ne!(changed.binding_for_alpn(&[1; 32], &[2; 32], &[3; 32], SESSION_ALPN).unwrap(), expected);
        assert_ne!(original.binding_for_alpn(&[4; 32], &[2; 32], &[3; 32], SESSION_ALPN).unwrap(), expected);
        assert_ne!(original.binding_for_alpn(&[1; 32], &[2; 32], &[3; 32], PAIR_ALPN).unwrap(), expected);
        changed.capabilities.insert("_grant".into(), serde_json::json!({}));
        assert!(changed.validate().is_err());
    }

    #[test]
    fn only_unambiguous_versioned_records_are_accepted() {
        let message = Message::challenge(challenge());
        assert_eq!(Message::from_slice(&message.to_vec().unwrap()).unwrap(), message);
        let mut ambiguous = message.clone();
        ambiguous.binding = Some(vec![1; 32]);
        assert!(ambiguous.to_vec().is_err());
        let mut unknown: Value = serde_json::from_slice(&message.to_vec().unwrap()).unwrap();
        unknown["owner_id"] = Value::String("forged-owner".into());
        assert!(Message::from_slice(&serde_json::to_vec(&unknown).unwrap()).is_err());
    }

    #[test]
    fn record_dispatch_separates_enrollment_and_auth() {
        let redeem = Message::redeem(&[7; 32]).to_vec().unwrap();
        assert!(matches!(Record::parse(&redeem).unwrap(), Record::Enrollment(_)));
        let result = AuthMessage::AuthResult { version: 1, ok: false, server_proof: None, retry_after_ms: Some(5) };
        assert!(matches!(Record::parse(&result.to_vec().unwrap()).unwrap(), Record::Auth(_)));
        assert!(Record::parse(br#"{"version":1}"#).is_err());
    }
}
