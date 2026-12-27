// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Connect records on the enrollment lane that AutoYou-Server does not need
//! (it verifies its owner's password and authenticator over its own website
//! before issuing a pairing answer):
//!
//! * [`AuthMessage`]: a SCRAM-style password proof (Argon2id) with an optional
//!   RFC 6238 authenticator code, bound to the connection exporter;
//! * [`LinkIdentify`]: the Ed25519 identity proof used on WebRTC links, where
//!   no TLS raw public key authenticates the endpoint.
//!
//! Byte fields are unpadded base64url so browser and mobile code can build
//! them without a binary JSON convention.

use crate::{ProtocolError, enrollment::MAX_ENROLLMENT_BYTES};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Argon2id cost. Defaults follow the OWASP 2025 minimum (19 MiB, t=2, p=1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { m_kib: 19 * 1024, t: 2, p: 1 }
    }
}

impl KdfParams {
    /// Bounds a hostile host cannot exceed to exhaust a client's memory/CPU.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if !(8 * 1024..=256 * 1024).contains(&self.m_kib) || !(1..=10).contains(&self.t) || !(1..=4).contains(&self.p) {
            return Err(ProtocolError::InvalidEnvelope);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    Password,
    Totp,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AuthMessage {
    /// Host -> peer: prove the share password (and authenticator code).
    AuthChallenge { version: u8, methods: Vec<AuthMethod>, salt: String, kdf: KdfParams, nonce: String },
    /// Peer -> host.
    AuthProof {
        version: u8,
        client_nonce: String,
        client_proof: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        totp: Option<String>,
    },
    /// Peer -> host after a pairing `Ready`: keep this link and run the
    /// session challenge on it instead of reconnecting. AutoYou-Server hosts
    /// close the pairing link instead, and the peer reconnects.
    SessionContinue { version: u8 },
    /// Host -> peer, sent only on failure (`ok: false`) before closing. On
    /// success the server proof travels in the challenge capabilities
    /// (`server_proof`), so it is bound into the enrollment transcript.
    AuthResult {
        version: u8,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_proof: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u64>,
    },
}

impl AuthMessage {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let ok = match self {
            Self::AuthChallenge { version, methods, salt, kdf, nonce } => {
                kdf.validate()?;
                *version == 1
                    && methods.contains(&AuthMethod::Password)
                    && methods.len() <= 2
                    && decode_len(salt, 16)
                    && decode_len(nonce, 32)
            }
            Self::AuthProof { version, client_nonce, client_proof, totp } => {
                *version == 1
                    && decode_len(client_nonce, 32)
                    && decode_len(client_proof, 32)
                    && totp.as_ref().is_none_or(|code| (6..=8).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_digit()))
            }
            Self::SessionContinue { version } => *version == 1,
            Self::AuthResult { version, ok, server_proof, retry_after_ms } => {
                *version == 1
                    && (!ok || server_proof.as_ref().is_some_and(|proof| decode_len(proof, 32)))
                    && retry_after_ms.is_none_or(|ms| ms <= 24 * 3600 * 1000)
            }
        };
        if ok { Ok(()) } else { Err(ProtocolError::InvalidEnvelope) }
    }

    pub fn from_slice(bytes: &[u8]) -> Result<Self, ProtocolError> {
        if bytes.len() > MAX_ENROLLMENT_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        let message: Self = serde_json::from_slice(bytes).map_err(|_| ProtocolError::InvalidEnvelope)?;
        message.validate()?;
        Ok(message)
    }

    pub fn to_vec(&self) -> Result<Vec<u8>, ProtocolError> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| ProtocolError::InvalidEnvelope)
    }
}

pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(text: &str) -> Result<Vec<u8>, ProtocolError> {
    if text.len() > 4096 {
        return Err(ProtocolError::InvalidEnvelope);
    }
    URL_SAFE_NO_PAD.decode(text).map_err(|_| ProtocolError::InvalidEnvelope)
}

pub fn unb64_32(text: &str) -> Result<[u8; 32], ProtocolError> {
    unb64(text)?.try_into().map_err(|_| ProtocolError::InvalidEnvelope)
}

fn decode_len(text: &str, len: usize) -> bool {
    unb64(text).is_ok_and(|bytes| bytes.len() == len)
}

/// The message both sides MAC in the password exchange. Every component is
/// length-prefixed so no two transcripts can collide.
#[allow(clippy::too_many_arguments)]
pub fn password_transcript(
    exporter: &[u8; 32],
    initiator: &[u8; 32],
    acceptor: &[u8; 32],
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    salt: &[u8],
    kdf: &KdfParams,
    protocol: &[u8],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"AutoYou Connect password transcript v1\0");
    let kdf_bytes = [kdf.m_kib.to_be_bytes(), kdf.t.to_be_bytes(), kdf.p.to_be_bytes()].concat();
    for bytes in [
        exporter.as_slice(),
        initiator.as_slice(),
        acceptor.as_slice(),
        server_nonce.as_slice(),
        client_nonce.as_slice(),
        salt,
        kdf_bytes.as_slice(),
        protocol,
    ] {
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
    }
    digest.finalize().into()
}

/// WebRTC identity proof. Each side signs the link binding (derived from both
/// DTLS fingerprints) with its Ed25519 endpoint key. A tampered offer/answer
/// changes the binding, so a relaying attacker cannot present either key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LinkIdentify {
    pub version: u8,
    pub kind: String,
    pub endpoint_id: String,
    /// `"pair"` or `"session"`: which AutoYou ALPN this link stands in for.
    pub protocol: String,
    pub initiator: bool,
    pub signature: String,
}

pub const LINK_IDENTIFY_KIND: &str = "link_identify";

impl LinkIdentify {
    pub fn signed_message(binding: &[u8; 32], initiator: bool, protocol: &str) -> Vec<u8> {
        let mut message = b"AutoYou Connect WebRTC identity v1\0".to_vec();
        message.extend_from_slice(binding);
        message.push(u8::from(initiator));
        message.extend_from_slice(protocol.as_bytes());
        message
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.version != 1
            || self.kind != LINK_IDENTIFY_KIND
            || !matches!(self.protocol.as_str(), "pair" | "session")
            || unb64(&self.signature).map(|sig| sig.len()) != Ok(64)
        {
            return Err(ProtocolError::InvalidEnvelope);
        }
        crate::endpoint_bytes(&self.endpoint_id)?;
        Ok(())
    }

    pub fn alpn(&self) -> &'static [u8] {
        if self.protocol == "pair" { crate::PAIR_ALPN } else { crate::SESSION_ALPN }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_records_round_trip_and_reject_hostile_parameters() {
        let challenge = AuthMessage::AuthChallenge {
            version: 1,
            methods: vec![AuthMethod::Password, AuthMethod::Totp],
            salt: b64(&[1; 16]),
            kdf: KdfParams::default(),
            nonce: b64(&[2; 32]),
        };
        assert_eq!(AuthMessage::from_slice(&challenge.to_vec().unwrap()).unwrap(), challenge);
        let hostile = AuthMessage::AuthChallenge {
            version: 1,
            methods: vec![AuthMethod::Password],
            salt: b64(&[1; 16]),
            kdf: KdfParams { m_kib: 4 * 1024 * 1024, t: 1, p: 1 },
            nonce: b64(&[2; 32]),
        };
        assert!(hostile.to_vec().is_err());
        let proof = AuthMessage::AuthProof {
            version: 1,
            client_nonce: b64(&[3; 32]),
            client_proof: b64(&[4; 32]),
            totp: Some("12a456".into()),
        };
        assert!(proof.to_vec().is_err());
    }

    #[test]
    fn transcript_changes_with_each_component() {
        let base = password_transcript(&[1; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 32], &[6; 16], &KdfParams::default(), b"p");
        assert_ne!(
            base,
            password_transcript(&[9; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 32], &[6; 16], &KdfParams::default(), b"p")
        );
        assert_ne!(
            base,
            password_transcript(&[1; 32], &[2; 32], &[3; 32], &[4; 32], &[9; 32], &[6; 16], &KdfParams::default(), b"p")
        );
        let weaker = KdfParams { t: 1, ..KdfParams::default() };
        assert_ne!(base, password_transcript(&[1; 32], &[2; 32], &[3; 32], &[4; 32], &[5; 32], &[6; 16], &weaker, b"p"));
    }
}
