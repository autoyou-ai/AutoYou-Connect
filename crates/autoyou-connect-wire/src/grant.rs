// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Grants and the AutoYou-Server pairing answer, field-for-field compatible
//! with `autoyou-protocol::client`.

use crate::{Principal, ProtocolError, endpoint_bytes};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const INVITATION_LIFETIME_SECONDS: u64 = 600;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClientGrant {
    pub endpoint_id: String,
    pub device_id: String,
    pub owner_key: String,
    pub canonical_user_id: String,
    pub conversation_key: String,
    pub origin_transport: String,
    pub origin_sender_id: String,
    pub pairing_mode: String,
    pub device_ownership: String,
    pub authorization_epoch: u64,
    pub expires_at_ms: u64,
    pub scopes: Vec<String>,
}

impl ClientGrant {
    pub fn principal(&self, generation: u64) -> Principal {
        Principal {
            endpoint_id: self.endpoint_id.clone(),
            device_id: self.device_id.clone(),
            owner_id: self.owner_key.clone(),
            conversation_id: self.conversation_key.clone(),
            generation,
            authorization_epoch: self.authorization_epoch,
            expires_at_ms: self.expires_at_ms,
            scopes: self.scopes.clone(),
        }
    }

    pub fn validate(&self, now_ms: u64) -> Result<(), ProtocolError> {
        endpoint_bytes(&self.endpoint_id)?;
        self.principal(1).validate()?;
        if self.expires_at_ms <= now_ms {
            return Err(ProtocolError::Revoked);
        }
        if !matches!(self.device_ownership.as_str(), "own" | "shared")
            || [&self.canonical_user_id, &self.origin_transport, &self.origin_sender_id, &self.pairing_mode]
                .iter()
                .any(|s| s.is_empty() || s.len() > 512)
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

    /// A Connect peer grant. `origin_transport = "peer"` and shared ownership
    /// match the AutoYou Peer Link rules, so the same store format works.
    pub fn connect_peer(endpoint_id: &str, device_id: &str, host_owner: &str, scopes: &[String], expires_at_ms: u64) -> Self {
        let mut scopes: Vec<String> = scopes.to_vec();
        scopes.sort();
        scopes.dedup();
        Self {
            endpoint_id: endpoint_id.to_string(),
            device_id: device_id.to_string(),
            owner_key: host_owner.to_string(),
            canonical_user_id: format!("connect:{device_id}"),
            conversation_key: format!("connect:{host_owner}:{device_id}"),
            origin_transport: "peer".into(),
            origin_sender_id: endpoint_id.to_string(),
            pairing_mode: "connect-v1".into(),
            device_ownership: "shared".into(),
            authorization_epoch: 1,
            expires_at_ms,
            scopes,
        }
    }
}

/// The JSON an AutoYou host returns after its owner verified password (and
/// authenticator) and approved the device. A Connect client can redeem it
/// directly against an AutoYou-Server Iroh host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PairingAnswer {
    pub version: u8,
    pub endpoint_id: String,
    pub ticket: String,
    pub redemption: String,
    pub redemption_expires_in_seconds: u64,
    pub grant: ClientGrant,
    pub capabilities: Map<String, Value>,
}

impl PairingAnswer {
    pub fn from_json(json: &str, local_endpoint: &str, now_ms: u64) -> Result<Self, ProtocolError> {
        if json.len() > 32 * 1024 {
            return Err(ProtocolError::FrameTooLarge);
        }
        let answer: Self = serde_json::from_str(json).map_err(|_| ProtocolError::InvalidEnvelope)?;
        let max_lifetime = match answer.grant.origin_transport.as_str() {
            "peer" => {
                if !answer.grant.scopes.iter().any(|scope| scope == "peer")
                    || answer
                        .grant
                        .scopes
                        .iter()
                        .any(|scope| !matches!(scope.as_str(), "peer" | "chat" | "browser" | "files" | "media"))
                    || answer.grant.device_ownership != "shared"
                {
                    return Err(ProtocolError::InvalidEnvelope);
                }
                INVITATION_LIFETIME_SECONDS
            }
            "room" => {
                if !["room", "chat"].iter().all(|required| answer.grant.scopes.iter().any(|scope| scope == *required))
                    || answer
                        .grant
                        .scopes
                        .iter()
                        .any(|scope| !matches!(scope.as_str(), "room" | "chat" | "room_federation" | "files" | "media"))
                    || answer.grant.pairing_mode != "room-v4"
                    || answer.grant.device_ownership != "shared"
                    || answer.capabilities.get("application").and_then(Value::as_str) != Some("room")
                {
                    return Err(ProtocolError::InvalidEnvelope);
                }
                INVITATION_LIFETIME_SECONDS
            }
            _ => 60,
        };
        if answer.version != 1
            || answer.grant.endpoint_id != local_endpoint
            || answer.ticket.is_empty()
            || answer.ticket.len() > 16 * 1024
            || answer.redemption.len() != 44
            || !(1..=max_lifetime).contains(&answer.redemption_expires_in_seconds)
            || answer.capabilities.len() > 64
            || answer.capabilities.contains_key("_grant")
            || serde_json::to_vec(&answer.capabilities).map_err(|_| ProtocolError::InvalidEnvelope)?.len() > 8192
        {
            return Err(ProtocolError::InvalidEnvelope);
        }
        answer.grant.validate(now_ms)?;
        endpoint_bytes(&answer.endpoint_id)?;
        answer.secret()?;
        Ok(answer)
    }

    /// The 32-byte redemption secret (standard base64url with padding).
    pub fn secret(&self) -> Result<[u8; 32], ProtocolError> {
        use base64::{Engine, engine::general_purpose::URL_SAFE};
        URL_SAFE
            .decode(&self.redemption)
            .map_err(|_| ProtocolError::InvalidEnvelope)?
            .try_into()
            .map_err(|_| ProtocolError::InvalidEnvelope)
    }
}
