// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! SCRAM-style password proof with Argon2id.
//!
//! ```text
//! salted     = Argon2id(password, salt, kdf)
//! client_key = HMAC(salted, "Client Key")     stored_key = SHA256(client_key)
//! server_key = HMAC(salted, "Server Key")
//! proof      = client_key XOR HMAC(stored_key, transcript)
//! server     = HMAC(server_key, transcript)
//! ```
//!
//! `transcript` ([`autoyou_connect_wire::auth::password_transcript`]) binds
//! the transport exporter, both endpoint keys and both nonces, so a proof is
//! useless on any other connection.

use crate::{AuthError, random_bytes};
use argon2::{Algorithm, Argon2, Params, Version};
use autoyou_connect_wire::auth::{KdfParams, b64, unb64};
use ring::hmac;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const MIN_PASSWORD_CHARS: usize = 8;

/// What the host stores. It cannot be replayed as a password.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordVerifier {
    pub salt: String,
    pub kdf: KdfParams,
    pub stored_key: String,
    pub server_key: String,
}

impl std::fmt::Debug for PasswordVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordVerifier").field("kdf", &self.kdf).finish_non_exhaustive()
    }
}

fn salted(password: &str, salt: &[u8], kdf: &KdfParams) -> Result<Zeroizing<[u8; 32]>, AuthError> {
    kdf.validate().map_err(|_| AuthError::Invalid)?;
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32)).map_err(|_| AuthError::Invalid)?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, out.as_mut())
        .map_err(|_| AuthError::Invalid)?;
    Ok(out)
}

fn mac(key: &[u8], message: &[u8]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&key, message);
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

struct Keys {
    client: Zeroizing<[u8; 32]>,
    server: Zeroizing<[u8; 32]>,
}

fn keys(password: &str, salt: &[u8], kdf: &KdfParams) -> Result<Keys, AuthError> {
    let salted = salted(password, salt, kdf)?;
    Ok(Keys {
        client: Zeroizing::new(mac(salted.as_ref(), b"Client Key")),
        server: Zeroizing::new(mac(salted.as_ref(), b"Server Key")),
    })
}

impl PasswordVerifier {
    pub fn new(password: &str, kdf: KdfParams) -> Result<Self, AuthError> {
        if password.chars().count() < MIN_PASSWORD_CHARS || password.len() > 1024 {
            return Err(AuthError::Invalid);
        }
        let salt: [u8; 16] = random_bytes()?;
        let keys = keys(password, &salt, &kdf)?;
        let stored: [u8; 32] = Sha256::digest(keys.client.as_ref()).into();
        Ok(Self { salt: b64(&salt), kdf, stored_key: b64(&stored), server_key: b64(keys.server.as_ref()) })
    }

    pub fn salt_bytes(&self) -> Result<Vec<u8>, AuthError> {
        unb64(&self.salt).map_err(|_| AuthError::Invalid)
    }

    /// Check a client proof. On success returns the server proof to send back.
    pub fn verify(&self, transcript: &[u8; 32], proof: &[u8; 32]) -> Result<[u8; 32], AuthError> {
        let stored: [u8; 32] =
            unb64(&self.stored_key).map_err(|_| AuthError::Invalid)?.try_into().map_err(|_| AuthError::Invalid)?;
        let server_key = Zeroizing::new(unb64(&self.server_key).map_err(|_| AuthError::Invalid)?);
        let signature = mac(&stored, transcript);
        let mut client_key = Zeroizing::new([0u8; 32]);
        for (index, byte) in client_key.iter_mut().enumerate() {
            *byte = proof[index] ^ signature[index];
        }
        let candidate: [u8; 32] = Sha256::digest(client_key.as_ref()).into();
        if !bool::from(candidate.ct_eq(&stored)) {
            return Err(AuthError::Denied);
        }
        Ok(mac(&server_key, transcript))
    }
}

/// Client side: the proof for `transcript` and the server proof to expect.
pub fn client_proof(
    password: &str,
    salt: &[u8],
    kdf: &KdfParams,
    transcript: &[u8; 32],
) -> Result<([u8; 32], [u8; 32]), AuthError> {
    let keys = keys(password, salt, kdf)?;
    let stored: [u8; 32] = Sha256::digest(keys.client.as_ref()).into();
    let signature = mac(&stored, transcript);
    let mut proof = [0u8; 32];
    for (index, byte) in proof.iter_mut().enumerate() {
        *byte = keys.client[index] ^ signature[index];
    }
    Ok((proof, mac(keys.server.as_ref(), transcript)))
}

pub fn server_proof_matches(expected: &[u8; 32], received: &[u8]) -> bool {
    received.len() == 32 && bool::from(expected.ct_eq(received))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fast() -> KdfParams {
        KdfParams { m_kib: 8 * 1024, t: 1, p: 1 }
    }

    #[test]
    fn correct_password_proves_and_server_proof_verifies() {
        let verifier = PasswordVerifier::new("synthetic correct horse", fast()).unwrap();
        let salt = verifier.salt_bytes().unwrap();
        let transcript = [7u8; 32];
        let (proof, expected_server) = client_proof("synthetic correct horse", &salt, &fast(), &transcript).unwrap();
        let server = verifier.verify(&transcript, &proof).unwrap();
        assert!(server_proof_matches(&expected_server, &server));
    }

    #[test]
    fn wrong_password_or_other_transcript_is_denied() {
        let verifier = PasswordVerifier::new("synthetic correct horse", fast()).unwrap();
        let salt = verifier.salt_bytes().unwrap();
        let (wrong, _) = client_proof("synthetic wrong horse!", &salt, &fast(), &[7; 32]).unwrap();
        assert!(matches!(verifier.verify(&[7; 32], &wrong), Err(AuthError::Denied)));
        let (proof, _) = client_proof("synthetic correct horse", &salt, &fast(), &[7; 32]).unwrap();
        assert!(matches!(verifier.verify(&[8; 32], &proof), Err(AuthError::Denied)));
    }

    #[test]
    fn short_passwords_and_hostile_kdf_are_refused() {
        assert!(PasswordVerifier::new("short", fast()).is_err());
        assert!(client_proof("whatever-long", &[0; 16], &KdfParams { m_kib: 1, t: 1, p: 1 }, &[0; 32]).is_err());
    }
}
