// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The shareable Connect ticket: everything a peer needs to reach and enroll
//! with a host, without any rendezvous, signaling or account server.
//!
//! AutoYou and Connect share AY/1. The original Connect scheme remains readable:
//!
//! ```text
//! autoyou-connect://connect#t=ayc1.<unpadded base64url(JSON)>
//! ```
//!
//! The ticket rides in the fragment, as AutoYou's other links carry their
//! secrets: a fragment is never sent to a server, even when a link is opened
//! through a web fallback page. The bare `ayc1.` payload and the query form
//! `autoyou://connect?t=` are accepted too.

use crate::{
    ProtocolError,
    auth::{b64, unb64_32},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

pub const PREFIX: &str = "ayc1.";
pub const SCHEME: &str = "autoyou-connect://";
pub const LINK: &str = "autoyou-connect://connect#t=";
const MAX_TICKET_BYTES: usize = 8 * 1024;

/// How a host admits new peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SecurityMode {
    /// Single-use invitation secret per device, expiring after ten minutes.
    /// No passcode to type; the peer's key is pinned after enrollment.
    #[default]
    Invite,
    /// Reusable share link: anyone holding the ticket may enroll until it
    /// expires or is rotated. Easiest for sharing an app with a group.
    Link,
    /// Ticket plus the share password (Argon2id, SCRAM-style proof).
    Password,
    /// Ticket plus password plus a 6-digit authenticator (RFC 6238) code.
    PasswordTotp,
}

impl SecurityMode {
    pub fn needs_password(self) -> bool {
        matches!(self, Self::Password | Self::PasswordTotp)
    }
    pub fn needs_totp(self) -> bool {
        self == Self::PasswordTotp
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Invite => "invite",
            Self::Link => "link",
            Self::Password => "password",
            Self::PasswordTotp => "password_totp",
        }
    }
}

impl SecurityMode {
    /// The matching AutoYou-Server security mode name.
    pub fn autoyou_name(self) -> &'static str {
        match self {
            Self::Invite | Self::Link => "normal",
            Self::Password => "secure",
            Self::PasswordTotp => "secure_professional",
        }
    }
}

impl std::str::FromStr for SecurityMode {
    type Err = ProtocolError;
    /// Accepts Connect names and the AutoYou-Server security mode names
    /// (`normal`/`none`, `secure`, `secure_professional`).
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "invite" | "ticket" | "default" | "normal" | "none" => Self::Invite,
            "link" | "open" | "share" => Self::Link,
            "password" | "secure" => Self::Password,
            "password_totp" | "totp" | "password+totp" | "authenticator" | "secure_professional" => Self::PasswordTotp,
            _ => return Err(ProtocolError::InvalidEnvelope),
        })
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectTicket {
    pub v: u8,
    /// Primary route text: an Iroh `EndpointTicket` or a `quic://<endpoint_id>@<addrs>` route.
    pub endpoint: String,
    pub security: SecurityMode,
    /// Unpadded base64url 32-byte redemption secret.
    pub secret: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub services: Vec<String>,
    /// Optional direct `noq` QUIC route (`quic://<endpoint_id>@<addrs>`), pinned to the same host key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic: Option<String>,
    /// Optional host-run WebRTC offer endpoint (the host itself, never a
    /// third party), for browsers that cannot speak QUIC to the host.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webrtc: Option<String>,
    /// Optional Personal Agent Protocol (Poppy v1.0) offline-pairing capability metadata.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pap: Option<crate::pap::PapTicketMetadata>,
}

impl std::fmt::Debug for ConnectTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectTicket")
            .field("v", &self.v)
            .field("endpoint", &self.endpoint)
            .field("security", &self.security)
            .field("secret", &"<redacted>")
            .field("name", &self.name)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("services", &self.services)
            .field("quic", &self.quic.is_some())
            .field("webrtc", &self.webrtc.is_some())
            .field("pap", &self.pap.is_some())
            .finish()
    }
}

impl ConnectTicket {
    pub fn new(endpoint: String, security: SecurityMode, secret: &[u8; 32]) -> Self {
        Self {
            v: 1,
            endpoint,
            security,
            secret: b64(secret),
            name: None,
            expires_at_ms: None,
            services: Vec::new(),
            quic: None,
            webrtc: None,
            pap: None,
        }
    }

    pub fn secret_bytes(&self) -> Result<[u8; 32], ProtocolError> {
        unb64_32(&self.secret)
    }

    /// The endpoint id this ticket routes to (canonical text form).
    pub fn endpoint_id(&self) -> Result<String, ProtocolError> {
        let key = crate::identity::ticket_endpoint(&self.endpoint)?;
        crate::endpoint_string(&key)
    }

    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.v != 1
            || self.endpoint.len() > 4096
            || self.name.as_ref().is_some_and(|n| n.is_empty() || n.len() > 128)
            || self.services.len() > 64
            || self.services.iter().any(|s| s.is_empty() || s.len() > 64)
            || self.quic.as_ref().is_some_and(|q| q.len() > 2048 || !q.starts_with("quic://"))
            || self.webrtc.as_ref().is_some_and(|u| u.len() > 512 || !(u.starts_with("http://") || u.starts_with("https://")))
        {
            return Err(ProtocolError::InvalidEnvelope);
        }
        self.secret_bytes()?;
        let primary_key = crate::identity::ticket_endpoint(&self.endpoint)?;
        if let Some(quic) = &self.quic {
            let quic_key = crate::identity::ticket_endpoint(quic)?;
            if quic_key != primary_key {
                return Err(ProtocolError::InvalidEnvelope);
            }
        }
        if let Some(pap) = &self.pap {
            pap.validate()?;
        }
        Ok(())
    }

    pub fn expired(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_some_and(|at| at <= now_ms)
    }

    pub fn encode(&self) -> Result<String, ProtocolError> {
        self.validate()?;
        let json = serde_json::to_vec(self).map_err(|_| ProtocolError::InvalidEnvelope)?;
        Ok(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(json)))
    }

    /// The canonical AY/1 Connect link.
    pub fn link(&self) -> Result<String, ProtocolError> {
        let direct = self.endpoint.starts_with("quic://");
        let quic = if direct { Some(self.endpoint.as_str()) } else { self.quic.as_deref() };
        let iroh = self.endpoint.starts_with("endpoint").then_some(self.endpoint.as_str());
        let rtc = self.webrtc.as_deref().filter(|v| v.starts_with("https://") || v.starts_with("wss://"));
        crate::ay::issue(
            "c",
            self.security.as_str(),
            &self.encode()?,
            Some(&crate::identity::ticket_endpoint(&self.endpoint)?),
            [quic, iroh, None, rtc],
            self.expires_at_ms.map(|ms| ms / 1000),
        )
    }

    /// Accepts Connect links, pasted legacy `autoyou://connect` links,
    /// `?t=`, the bare `ayc1.` payload, and surrounding whitespace.
    pub fn decode(text: &str) -> Result<Self, ProtocolError> {
        let text = text.trim();
        let ay = text.starts_with("ay://").then(|| crate::ay::parse(text, "c")).transpose()?;
        let text = ay.as_ref().map_or(text, |t| t.payload.as_str());
        let scheme = [SCHEME, "autoyou://"]
            .into_iter()
            .find(|scheme| text.get(..scheme.len()).is_some_and(|prefix| prefix.eq_ignore_ascii_case(scheme)));
        let text = if let Some(scheme) = scheme {
            let rest = &text[scheme.len()..];
            let rest = rest.strip_prefix("connect").ok_or(ProtocolError::UnsupportedVersion)?;
            let rest = rest.strip_prefix('/').unwrap_or(rest);
            let parameters = rest.strip_prefix('#').or_else(|| rest.strip_prefix('?')).ok_or(ProtocolError::InvalidEnvelope)?;
            parameters.split(['&', '#']).find_map(|pair| pair.strip_prefix("t=")).ok_or(ProtocolError::InvalidEnvelope)?
        } else {
            text
        };
        let body = text.strip_prefix(PREFIX).ok_or(ProtocolError::UnsupportedVersion)?;
        if body.len() > MAX_TICKET_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        let json = URL_SAFE_NO_PAD.decode(body).map_err(|_| ProtocolError::InvalidEnvelope)?;
        let ticket: Self = serde_json::from_slice(&json).map_err(|_| ProtocolError::InvalidEnvelope)?;
        ticket.validate()?;
        if let Some(t) = ay {
            if t.mode != ticket.security.as_str()
                || (t.key != "-" && t.key != b64(&crate::identity::ticket_endpoint(&ticket.endpoint)?))
            {
                return Err(ProtocolError::InvalidEnvelope);
            }
            if ticket.expires_at_ms.is_some_and(|exp| exp <= crate::now_ms()) {
                return Err(ProtocolError::Expired);
            }
        }
        Ok(ticket)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint() -> String {
        let id = iroh_base::SecretKey::from_bytes(&[5; 32]).public();
        iroh_tickets::endpoint::EndpointTicket::new(iroh_base::EndpointAddr::new(id)).to_string()
    }

    #[test]
    fn ticket_round_trips_through_text_and_autoyou_link() {
        let mut ticket = ConnectTicket::new(endpoint(), SecurityMode::PasswordTotp, &[9; 32]);
        ticket.name = Some("Studio Mac".into());
        ticket.services = vec!["web".into()];
        let text = ticket.encode().unwrap();
        assert!(text.starts_with(PREFIX));
        assert_eq!(ConnectTicket::decode(&text).unwrap(), ticket);
        let link = ticket.link().unwrap();
        assert!(link.starts_with("ay://c#1.c."));
        assert_eq!(ConnectTicket::decode(&format!("  {link}\n")).unwrap(), ticket);
        for prefix in ["AutoYou-Connect://connect?t=", "autoyou://connect#t=", "AutoYou://connect?t="] {
            assert_eq!(ConnectTicket::decode(&format!("{prefix}{text}")).unwrap(), ticket);
        }
        assert!(ConnectTicket::decode(&link.replace("ay://c#", "ay://l#")).is_err());
        assert_eq!(ticket.secret_bytes().unwrap(), [9; 32]);
        assert_eq!(ticket.endpoint_id().unwrap(), iroh_base::SecretKey::from_bytes(&[5; 32]).public().to_string());
    }

    #[test]
    fn malformed_tickets_are_rejected() {
        assert!(ConnectTicket::decode("ayc2.abc").is_err());
        assert!(ConnectTicket::decode("ayc1.!!!").is_err());
        assert!(ConnectTicket::decode("🦀🦀🦀🦀🦀").is_err());
        let mut ticket = ConnectTicket::new(endpoint(), SecurityMode::Invite, &[1; 32]);
        ticket.secret = b64(&[1; 16]);
        assert!(ticket.encode().is_err());
        assert_eq!("password+totp".parse::<SecurityMode>().unwrap(), SecurityMode::PasswordTotp);
        assert_eq!("secure_professional".parse::<SecurityMode>().unwrap(), SecurityMode::PasswordTotp);
        assert_eq!(SecurityMode::Password.autoyou_name(), "secure");

        // A `quic` hint naming the same host key validates; naming another key fails closed.
        let mut valid_q = ConnectTicket::new(endpoint(), SecurityMode::Invite, &[2; 32]);
        let same_id = valid_q.endpoint_id().unwrap();
        valid_q.quic = Some(format!("quic://{same_id}@127.0.0.1:4433"));
        assert!(valid_q.encode().is_ok());

        let other_id = iroh_base::SecretKey::from_bytes(&[99; 32]).public().to_string();
        valid_q.quic = Some(format!("quic://{other_id}@127.0.0.1:4433"));
        assert!(valid_q.encode().is_err());
    }
}
