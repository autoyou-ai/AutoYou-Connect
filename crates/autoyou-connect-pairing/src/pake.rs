// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust byte-compatible implementation of AutoYou's `pake1` Tier B
//! single-round-trip pairing envelope.
//!
//! Uses PBKDF2-HMAC-SHA256 (600,000 iterations), X25519 (`x25519-dalek`),
//! HKDF-SHA256 (`hkdf`), and AES-256-GCM (`aes-gcm`).
//!
//! Emits **v2** sealed TOTP envelopes whenever a TOTP code is provided (never
//! leaking the TOTP code in outer cleartext), and accepts both v1 and v2 on the
//! server side for wire compatibility.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Map, Value, json};
use sha2_11::{Digest, Sha256};
use std::num::NonZeroU32;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const PAKE_REQUEST_PREFIX: &str = "pake1:";
pub const PAKE_RESPONSE_PREFIX: &str = "pake1-answer:";
pub const PAKE_KDF_ITERATIONS: u32 = 600_000;

const SALT_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 12;
const INFO_REQUEST: &[u8] = b"AutoYou pairing PAKE1 request";
const INFO_RESPONSE: &[u8] = b"AutoYou pairing PAKE1 response";

#[derive(Debug, thiserror::Error)]
pub enum PakeError {
    #[error("invalid PAKE1 envelope: {0}")]
    Invalid(String),
    #[error("PAKE1 authentication or decryption failed")]
    Crypto,
}

#[derive(Clone)]
pub struct PakeClientSession {
    pub purpose: String,
    private_key: Zeroizing<[u8; 32]>,
    pub client_public_key: [u8; 32],
    pub salt: [u8; SALT_LENGTH],
    password_key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for PakeClientSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PakeClientSession").field("purpose", &self.purpose).finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct PakeServerReplyContext {
    pub purpose: String,
    pub client_public_key: [u8; 32],
    pub salt: [u8; SALT_LENGTH],
    password_key: Zeroizing<[u8; 32]>,
    pub totp_code: Option<String>,
}

impl std::fmt::Debug for PakeServerReplyContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PakeServerReplyContext").field("purpose", &self.purpose).finish_non_exhaustive()
    }
}

pub fn is_pake_request(value: &str) -> bool {
    value.trim().starts_with(PAKE_REQUEST_PREFIX)
}

pub fn is_pake_response(value: &str) -> bool {
    value.trim().starts_with(PAKE_RESPONSE_PREFIX)
}

fn fill_random<const N: usize>() -> Result<[u8; N], PakeError> {
    let mut out = [0u8; N];
    SystemRandom::new().fill(&mut out).map_err(|_| PakeError::Crypto)?;
    Ok(out)
}

fn derive_password_key(password: &str, salt: &[u8; SALT_LENGTH]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PAKE_KDF_ITERATIONS).unwrap(),
        salt,
        password.as_bytes(),
        key.as_mut(),
    );
    key
}

fn join_bar(parts: &[&[u8]]) -> Vec<u8> {
    let cap = parts.iter().map(|p| p.len() + 1).sum();
    let mut out = Vec::with_capacity(cap);
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b'|');
        }
        out.extend_from_slice(part);
    }
    out
}

fn request_aad(purpose: &str, salt: &[u8; SALT_LENGTH], client_pub: &[u8; 32]) -> Vec<u8> {
    join_bar(&[INFO_REQUEST, purpose.as_bytes(), salt, client_pub])
}

fn response_aad(purpose: &str, salt: &[u8; SALT_LENGTH], client_pub: &[u8; 32], server_pub: &[u8; 32]) -> Vec<u8> {
    join_bar(&[INFO_RESPONSE, purpose.as_bytes(), salt, client_pub, server_pub])
}

fn derive_session_key(
    shared_secret: &[u8; 32],
    purpose: &str,
    salt: &[u8; SALT_LENGTH],
    password_key: &[u8; 32],
    client_pub: &[u8; 32],
    server_pub: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, PakeError> {
    let pw_hash = Sha256::digest(password_key);
    let info = join_bar(&[INFO_RESPONSE, purpose.as_bytes(), client_pub, server_pub, pw_hash.as_slice()]);
    let hk = Hkdf::<Sha256>::new(Some(salt), shared_secret);
    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, okm.as_mut()).map_err(|_| PakeError::Crypto)?;
    Ok(okm)
}

fn b64e(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn b64d(value: &str) -> Result<Vec<u8>, PakeError> {
    let compact: String = value.chars().filter(|c| !matches!(c, '\r' | '\n' | ' ' | '\t')).collect();
    URL_SAFE_NO_PAD.decode(compact.trim_end_matches('=')).map_err(|_| PakeError::Invalid("invalid base64url".into()))
}

fn decode_envelope(envelope: &str, prefix: &str) -> Result<Map<String, Value>, PakeError> {
    let text = envelope.trim();
    let encoded = text.strip_prefix(prefix).ok_or_else(|| PakeError::Invalid("invalid PAKE1 prefix".into()))?;
    let raw = b64d(encoded)?;
    let val: Value = serde_json::from_slice(&raw).map_err(|_| PakeError::Invalid("invalid PAKE1 JSON".into()))?;
    val.as_object().cloned().ok_or_else(|| PakeError::Invalid("PAKE1 payload must be an object".into()))
}

/// Client: build a `pake1:...` request. Always emits v2 sealed TOTP when `totp_code` is provided.
pub fn build_pake_request(
    plaintext: &str,
    password: &str,
    purpose: &str,
    totp_code: Option<&str>,
) -> Result<(String, PakeClientSession), PakeError> {
    let normalized_totp = totp_code.map(str::trim).filter(|s| !s.is_empty());
    let (request_version, protected_plaintext) = if let Some(code) = normalized_totp {
        let sealed = json!({"v": 1, "payload": plaintext, "totp": code});
        (2u8, serde_json::to_string(&sealed).map_err(|_| PakeError::Crypto)?)
    } else {
        (1u8, plaintext.to_string())
    };
    let salt = fill_random::<SALT_LENGTH>()?;
    let password_key = derive_password_key(password, &salt);
    let priv_bytes = Zeroizing::new(fill_random::<32>()?);
    let secret = StaticSecret::from(*priv_bytes);
    let client_public_key = PublicKey::from(&secret).to_bytes();
    let nonce = fill_random::<NONCE_LENGTH>()?;
    let aad = request_aad(purpose, &salt, &client_public_key);

    let cipher = Aes256Gcm::new((&*password_key).into());
    let ciphertext = cipher
        .encrypt(&Nonce::from(nonce), Payload { msg: protected_plaintext.as_bytes(), aad: &aad })
        .map_err(|_| PakeError::Crypto)?;

    let payload = json!({
        "v": request_version,
        "purpose": purpose,
        "kdf": "pbkdf2-sha256",
        "iterations": PAKE_KDF_ITERATIONS,
        "salt": b64e(&salt),
        "client_pub": b64e(&client_public_key),
        "nonce": b64e(&nonce),
        "ciphertext": b64e(&ciphertext),
    });
    let json_bytes = serde_json::to_vec(&payload).map_err(|_| PakeError::Crypto)?;
    let session =
        PakeClientSession { purpose: purpose.to_string(), private_key: priv_bytes, client_public_key, salt, password_key };
    Ok((format!("{PAKE_REQUEST_PREFIX}{}", b64e(&json_bytes)), session))
}

/// Server: decrypt a `pake1:...` v1 or v2 request.
pub fn decrypt_pake_request(envelope: &str, password: &str) -> Result<(String, PakeServerReplyContext), PakeError> {
    let payload = decode_envelope(envelope, PAKE_REQUEST_PREFIX)?;
    let request_version = payload.get("v").and_then(Value::as_i64).unwrap_or(0);
    if request_version != 1 && request_version != 2 {
        return Err(PakeError::Invalid("unsupported PAKE1 request version".into()));
    }
    if payload.get("iterations").and_then(Value::as_u64) != Some(u64::from(PAKE_KDF_ITERATIONS)) {
        return Err(PakeError::Invalid("unsupported PAKE1 KDF iterations".into()));
    }
    let purpose = payload.get("purpose").and_then(Value::as_str).unwrap_or("autopair").to_string();
    let salt_vec = b64d(payload.get("salt").and_then(Value::as_str).unwrap_or_default())?;
    let pub_vec = b64d(payload.get("client_pub").and_then(Value::as_str).unwrap_or_default())?;
    let nonce_vec = b64d(payload.get("nonce").and_then(Value::as_str).unwrap_or_default())?;
    let ciphertext = b64d(payload.get("ciphertext").and_then(Value::as_str).unwrap_or_default())?;
    if salt_vec.len() != SALT_LENGTH || pub_vec.len() != 32 || nonce_vec.len() != NONCE_LENGTH {
        return Err(PakeError::Invalid("invalid PAKE1 request lengths".into()));
    }
    let mut salt = [0u8; SALT_LENGTH];
    salt.copy_from_slice(&salt_vec);
    let mut client_public_key = [0u8; 32];
    client_public_key.copy_from_slice(&pub_vec);

    let nonce_arr: [u8; NONCE_LENGTH] =
        nonce_vec.try_into().map_err(|_| PakeError::Invalid("invalid PAKE1 nonce length".into()))?;
    let password_key = derive_password_key(password, &salt);
    let aad = request_aad(&purpose, &salt, &client_public_key);
    let cipher = Aes256Gcm::new((&*password_key).into());
    let decrypted =
        cipher.decrypt(&Nonce::from(nonce_arr), Payload { msg: &ciphertext, aad: &aad }).map_err(|_| PakeError::Crypto)?;
    let mut plaintext = String::from_utf8(decrypted).map_err(|_| PakeError::Invalid("invalid UTF-8".into()))?;
    let mut totp_code = payload.get("totp").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);

    if request_version == 2 {
        let sealed: Value =
            serde_json::from_str(&plaintext).map_err(|_| PakeError::Invalid("invalid sealed PAKE1 v2 payload".into()))?;
        if sealed.get("v").and_then(Value::as_i64) != Some(1) {
            return Err(PakeError::Invalid("invalid sealed PAKE1 v2 version".into()));
        }
        plaintext = sealed
            .get("payload")
            .and_then(Value::as_str)
            .ok_or_else(|| PakeError::Invalid("missing sealed payload".into()))?
            .to_string();
        totp_code = sealed.get("totp").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    }

    let ctx = PakeServerReplyContext { purpose, client_public_key, salt, password_key, totp_code };
    Ok((plaintext, ctx))
}

/// Server: encrypt a `pake1-answer:...` response bound to the client's X25519 ephemeral key.
pub fn encrypt_pake_response(plaintext: &str, ctx: &PakeServerReplyContext) -> Result<String, PakeError> {
    let srv_priv_bytes = Zeroizing::new(fill_random::<32>()?);
    let srv_secret = StaticSecret::from(*srv_priv_bytes);
    let server_public_key = PublicKey::from(&srv_secret).to_bytes();
    let shared = srv_secret.diffie_hellman(&PublicKey::from(ctx.client_public_key));
    if !shared.was_contributory() {
        return Err(PakeError::Crypto);
    }
    let session_key = derive_session_key(
        shared.as_bytes(),
        &ctx.purpose,
        &ctx.salt,
        &ctx.password_key,
        &ctx.client_public_key,
        &server_public_key,
    )?;
    let nonce = fill_random::<NONCE_LENGTH>()?;
    let aad = response_aad(&ctx.purpose, &ctx.salt, &ctx.client_public_key, &server_public_key);
    let cipher = Aes256Gcm::new((&*session_key).into());
    let ciphertext =
        cipher.encrypt(&Nonce::from(nonce), Payload { msg: plaintext.as_bytes(), aad: &aad }).map_err(|_| PakeError::Crypto)?;

    let payload = json!({
        "v": 1,
        "purpose": ctx.purpose,
        "server_pub": b64e(&server_public_key),
        "nonce": b64e(&nonce),
        "ciphertext": b64e(&ciphertext),
    });
    let json_bytes = serde_json::to_vec(&payload).map_err(|_| PakeError::Crypto)?;
    Ok(format!("{PAKE_RESPONSE_PREFIX}{}", b64e(&json_bytes)))
}

/// Client: decrypt a `pake1-answer:...` response.
pub fn decrypt_pake_response(envelope: &str, session: &PakeClientSession) -> Result<String, PakeError> {
    let payload = decode_envelope(envelope, PAKE_RESPONSE_PREFIX)?;
    if payload.get("v").and_then(Value::as_i64) != Some(1) {
        return Err(PakeError::Invalid("unsupported PAKE1 response version".into()));
    }
    let purpose = payload.get("purpose").and_then(Value::as_str).unwrap_or("autopair");
    if purpose != session.purpose {
        return Err(PakeError::Invalid("PAKE1 response purpose mismatch".into()));
    }
    let pub_vec = b64d(payload.get("server_pub").and_then(Value::as_str).unwrap_or_default())?;
    let nonce_vec = b64d(payload.get("nonce").and_then(Value::as_str).unwrap_or_default())?;
    let ciphertext = b64d(payload.get("ciphertext").and_then(Value::as_str).unwrap_or_default())?;
    if pub_vec.len() != 32 || nonce_vec.len() != NONCE_LENGTH {
        return Err(PakeError::Invalid("invalid PAKE1 response lengths".into()));
    }
    let mut server_public_key = [0u8; 32];
    server_public_key.copy_from_slice(&pub_vec);

    let cli_secret = StaticSecret::from(*session.private_key);
    let shared = cli_secret.diffie_hellman(&PublicKey::from(server_public_key));
    if !shared.was_contributory() {
        return Err(PakeError::Crypto);
    }
    let session_key = derive_session_key(
        shared.as_bytes(),
        purpose,
        &session.salt,
        &session.password_key,
        &session.client_public_key,
        &server_public_key,
    )?;
    let nonce_arr: [u8; NONCE_LENGTH] =
        nonce_vec.try_into().map_err(|_| PakeError::Invalid("invalid PAKE1 nonce length".into()))?;
    let aad = response_aad(purpose, &session.salt, &session.client_public_key, &server_public_key);
    let cipher = Aes256Gcm::new((&*session_key).into());
    let plain =
        cipher.decrypt(&Nonce::from(nonce_arr), Payload { msg: &ciphertext, aad: &aad }).map_err(|_| PakeError::Crypto)?;
    String::from_utf8(plain).map_err(|_| PakeError::Invalid("invalid UTF-8 in PAKE1 response".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pake1_v2_seals_totp_and_round_trips() {
        let (req, sess) = build_pake_request("offer-payload", "synthetic-pw-2026", "autopair", Some("654321")).unwrap();
        assert!(is_pake_request(&req));
        // Outer envelope must NOT expose the TOTP code in cleartext.
        let outer = decode_envelope(&req, PAKE_REQUEST_PREFIX).unwrap();
        assert_eq!(outer["v"], 2);
        assert!(outer.get("totp").is_none());

        let (plain, ctx) = decrypt_pake_request(&req, "synthetic-pw-2026").unwrap();
        assert_eq!(plain, "offer-payload");
        assert_eq!(ctx.totp_code.as_deref(), Some("654321"));

        let resp = encrypt_pake_response("answer-payload", &ctx).unwrap();
        assert!(is_pake_response(&resp));
        assert_eq!(decrypt_pake_response(&resp, &sess).unwrap(), "answer-payload");

        assert!(decrypt_pake_request(&req, "wrong-password").is_err());
    }

    #[test]
    fn pake1_rejects_low_order_x25519_public_keys() {
        let (req, _) = build_pake_request("offer-payload", "synthetic-pw-2026", "autopair", None).unwrap();
        let (_, mut ctx) = decrypt_pake_request(&req, "synthetic-pw-2026").unwrap();
        ctx.client_public_key = [0u8; 32];
        assert!(encrypt_pake_response("answer-payload", &ctx).is_err());
    }
}
