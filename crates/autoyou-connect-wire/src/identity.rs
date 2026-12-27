// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Endpoint identity: one Ed25519 key per device. Its public half is the
//! Iroh endpoint id, so the same identity authenticates QUIC (TLS raw public
//! keys) and WebRTC ([`crate::auth::LinkIdentify`] signatures).

use crate::ProtocolError;

pub fn public_key(seed: &[u8; 32]) -> [u8; 32] {
    *iroh_base::SecretKey::from_bytes(seed).public().as_bytes()
}

pub fn sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    iroh_base::SecretKey::from_bytes(seed).sign(message).to_bytes()
}

pub fn verify(public: &[u8; 32], message: &[u8], signature: &[u8]) -> bool {
    let Ok(signature) = <[u8; 64]>::try_from(signature) else { return false };
    let Ok(key) = iroh_base::PublicKey::from_bytes(public) else { return false };
    key.verify(message, &iroh_base::Signature::from_bytes(&signature)).is_ok()
}

/// An Iroh endpoint ticket naming only the key (no address hints).
pub fn bare_ticket(public: &[u8; 32]) -> Result<String, ProtocolError> {
    let key = iroh_base::PublicKey::from_bytes(public).map_err(|_| ProtocolError::InvalidEnvelope)?;
    Ok(iroh_tickets::endpoint::EndpointTicket::new(iroh_base::EndpointAddr::new(key)).to_string())
}

/// The endpoint key an Iroh `EndpointTicket` or `quic://<endpoint_id>@<addrs>` route names.
pub fn ticket_endpoint(ticket: &str) -> Result<[u8; 32], ProtocolError> {
    let trimmed = ticket.trim();
    if trimmed.len() > 16 * 1024 {
        return Err(ProtocolError::FrameTooLarge);
    }
    if let Some(rest) = trimmed.strip_prefix("quic://") {
        let (id_part, addr_part) = rest.split_once('@').ok_or(ProtocolError::InvalidEnvelope)?;
        if addr_part.trim().is_empty() {
            return Err(ProtocolError::InvalidEnvelope);
        }
        return crate::endpoint_bytes(id_part);
    }
    let parsed: iroh_tickets::endpoint::EndpointTicket = trimmed.parse().map_err(|_| ProtocolError::InvalidEnvelope)?;
    Ok(*parsed.endpoint_addr().id.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signatures_verify_only_for_the_signing_key_and_message() {
        let seed = [11u8; 32];
        let public = public_key(&seed);
        let signature = sign(&seed, b"synthetic message");
        assert!(verify(&public, b"synthetic message", &signature));
        assert!(!verify(&public, b"other message", &signature));
        assert!(!verify(&public_key(&[12; 32]), b"synthetic message", &signature));
        assert!(bare_ticket(&public).unwrap().starts_with("endpoint"));
    }
}
