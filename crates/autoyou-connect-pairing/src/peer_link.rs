// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust **AutoYou Peer Link v3** codec, link parser/builder, replay guard,
//! and WebRTC DTLS 1.3/1.2 handshake (both Host/Answerer and Guest/Offerer).
//!
//! Uses the same wire format as the iOS, Android, desktop and Chrome clients.

use crate::autopair::{AutoPairClientResult, CHAT_CHANNEL_LABEL, IncomingPairedSession, parse_ice_servers_value};
use aes::Aes128;
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit, generic_array::GenericArray};
use autoyou_connect_webrtc::{DataChannelSpec, DtlsPolicy, IceServerSpec, RtcPeer, RtcPeerConfig};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use ring::{
    hmac, pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

pub const PEER_LINK_PROTOCOL_VERSION: u32 = 3;
pub const PEER_INVITATION_LIFETIME_SECONDS: i64 = 10 * 60;
pub const PEER_INVITATION_CLOCK_SKEW_SECONDS: i64 = 60;
pub const PEER_MAX_SIGNALING_BYTES: usize = 1024 * 1024;
pub const PEER_MAX_ENVELOPE_BYTES: usize = 512 * 1024;
pub const PEER_TRANSFER_LINK_MAX_BYTES: usize = 64 * 1024;
pub const PEER_HANDSHAKE_WAIT_SECONDS: u64 = autoyou_connect_webrtc::rtc_peer::PEER_LINK_WAIT.as_secs();

pub const COMMAND_OFFER: &str = "/peerpair";
pub const COMMAND_ANSWER: &str = "/peerpair_answer";
pub const MESSAGE_TYPE_PEER_CONTROL: &str = "peer_control";

const WIRE_PREFIX: &str = "v3";
const AUTH_CONTEXT: &[u8] = b"AutoYou Peer Link v3 authenticator\0";
const SALT_LENGTH: usize = 16;
const PBKDF2_ITERATIONS: u32 = 600_000;
const KNOWN_CAPABILITIES: [&str; 4] = ["browser", "chat", "downstream_media", "peer_media"];

#[derive(Debug, thiserror::Error)]
pub enum PeerLinkError {
    #[error("The peer message is too large.")]
    TooLarge,
    #[error("Paste a complete Peer Link invitation or reply from the other AutoYou app.")]
    MalformedCommand,
    #[error("This is not a secure Peer Link v3 message.")]
    InvalidWire,
    #[error("A valid 43-character Peer Link key is required.")]
    AuthenticatorRequired,
    #[error("The Peer Link key does not match this invitation.")]
    AuthenticatorMismatch,
    #[error("That reply belongs to a different invitation.")]
    WrongInvitation,
    #[error("That one-time Peer Link invitation has already been used.")]
    ReplayedInvitation,
    #[error("Peer Link version {0} is not supported (expected {PEER_LINK_PROTOCOL_VERSION}).")]
    UnsupportedVersion(u32),
    #[error("{0}")]
    InvalidPayload(String),
    #[error("WebRTC setup failed: {0}")]
    WebRtc(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerSdp {
    #[serde(rename = "type")]
    pub kind: String,
    pub sdp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PeerCandidate {
    pub candidate: String,
    // Android's nullable constructor parameters still require both JSON keys.
    #[serde(rename = "sdpMid")]
    pub sdp_mid: Option<String>,
    #[serde(rename = "sdpMLineIndex")]
    pub sdp_mline_index: Option<u16>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerOfferEnvelope {
    pub protocol: u32,
    pub offer: PeerSdp,
    #[serde(rename = "iceServers", default)]
    pub ice_servers: Vec<Value>,
    #[serde(default)]
    pub candidates: Vec<PeerCandidate>,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    #[serde(default)]
    pub requested: Vec<String>,
    #[serde(default)]
    pub prefer_direct: bool,
    pub invitation_id: String,
    pub offer_nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerAnswerEnvelope {
    pub protocol: u32,
    pub answer: PeerSdp,
    #[serde(default)]
    pub candidates: Vec<PeerCandidate>,
    pub device_id: String,
    pub device_name: String,
    pub platform: String,
    pub mode: String,
    pub hop: u32,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub upstream_name: Option<String>,
    pub link_id: String,
    pub invitation_id: String,
    pub offer_nonce: String,
    pub answer_nonce: String,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub enum PeerAnswerResult {
    Accepted(Box<PeerAnswerEnvelope>),
    Rejected(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectedPeerLink {
    pub command: String,
    pub invitation_id: String,
    pub raw_message: String,
}

pub fn now_epoch_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

pub fn current_platform_name() -> &'static str {
    match std::env::consts::OS {
        "macos" => "macos",
        "windows" => "windows",
        "linux" => "linux",
        "ios" => "ios",
        "android" => "android",
        _ => "linux",
    }
}

/// Validate a 43-character Peer Authenticator key (`^[A-Za-z0-9_-]{43}$`).
pub fn is_valid_authenticator(value: &str) -> bool {
    value.len() == 43 && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Generate a fresh 256-bit Peer Authenticator key (43 URL-safe base64 chars, no padding).
pub fn generate_authenticator() -> Result<String, PeerLinkError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    SystemRandom::new()
        .fill(raw.as_mut())
        .map_err(|_| PeerLinkError::InvalidPayload("CSPRNG failed to generate Peer Link key.".into()))?;
    Ok(URL_SAFE_NO_PAD.encode(raw.as_ref()))
}

fn generate_nonce() -> Result<String, PeerLinkError> {
    let mut raw = [0u8; 18];
    SystemRandom::new().fill(&mut raw).map_err(|_| PeerLinkError::InvalidPayload("CSPRNG failed to generate nonce.".into()))?;
    Ok(URL_SAFE_NO_PAD.encode(raw))
}

fn decode_b64url_flexible(input: &str) -> Option<Vec<u8>> {
    let clean: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty() {
        return None;
    }
    let unpadded = clean.trim_end_matches('=');
    URL_SAFE_NO_PAD
        .decode(unpadded)
        .or_else(|_| {
            let pad = (4 - (unpadded.len() % 4)) % 4;
            URL_SAFE.decode(format!("{unpadded}{}", "=".repeat(pad)))
        })
        .ok()
}

/// Extract a Peer Link authenticator key from either a raw 43-char key or a
/// `https://www.autoyou.me/peer-link/#key=...` / `autoyou://peer/connect#key=...` link.
pub fn extract_peer_authenticator(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if is_valid_authenticator(trimmed) {
        return Some(trimmed.to_string());
    }
    if trimmed.len() > 2048 {
        return None;
    }
    let (prefix, fragment) = trimmed.split_once('#')?;
    if !is_transfer_url_prefix(prefix) {
        return None;
    }
    let key = parse_single_fragment_param(fragment, "key")?;
    is_valid_authenticator(&key).then_some(key)
}

pub fn build_peer_authenticator_share_url(key: &str) -> Option<String> {
    is_valid_authenticator(key.trim()).then(|| format!("https://www.autoyou.me/peer-link/#key={}", key.trim()))
}

fn is_transfer_url_prefix(prefix: &str) -> bool {
    if prefix.contains('?') || prefix.contains('@') {
        return false;
    }
    let lower = prefix.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "https://www.autoyou.me/peer-link"
            | "https://www.autoyou.me/peer-link/"
            | "https://www.autoyou.me/share"
            | "https://www.autoyou.me/share/"
            | "https://app.autoyou.me/peer/connect"
            | "autoyou://peer/connect"
    )
}

fn parse_single_fragment_param(fragment: &str, expected_key: &str) -> Option<String> {
    let mut found: Option<String> = None;
    let mut count = 0usize;
    for pair in fragment.split('&') {
        if pair.is_empty() {
            return None;
        }
        let (k, v) = pair.split_once('=')?;
        count += 1;
        if count > 1 || k != expected_key {
            return None;
        }
        found = Some(v.to_string());
    }
    found
}

fn validate_wire_shape(message: &str) -> Option<(String, String)> {
    let trimmed = message.replace("```", "").trim().to_string();
    if trimmed.is_empty() || trimmed.len() > PEER_MAX_SIGNALING_BYTES {
        return None;
    }
    let (cmd, rest) = if let Some(after) = trimmed.strip_prefix(COMMAND_ANSWER) {
        (COMMAND_ANSWER, after.trim_start())
    } else {
        let after = trimmed.strip_prefix(COMMAND_OFFER)?;
        (COMMAND_OFFER, after.trim_start())
    };
    let parts: Vec<&str> = rest.splitn(4, '.').collect();
    if parts.len() != 4 || parts[0] != WIRE_PREFIX || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    if uuid::Uuid::parse_str(parts[1]).is_err() {
        return None;
    }
    if !is_valid_authenticator(parts[2]) {
        return None;
    }
    if parts[3].len() < 64 || !parts[3].bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'=')) {
        return None;
    }
    Some((cmd.to_string(), parts[1].to_string()))
}

/// Inspect pasted text or a share URL (`https://www.autoyou.me/peer-link/#message=...`,
/// `https://app.autoyou.me/peer/connect#message=...`, `autoyou://peer/connect#message=...`,
/// or raw `/peerpair` / `/peerpair_answer`) and return the unwrapped Peer Link v3 command.
pub fn inspect_peer_link_input(raw: &str) -> Option<InspectedPeerLink> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > PEER_MAX_SIGNALING_BYTES * 2 {
        return None;
    }
    let ay = if trimmed.starts_with("ay://") { Some(autoyou_connect_wire::ay::parse(trimmed, "l").ok()?) } else { None };
    let trimmed = ay.as_ref().map_or(trimmed, |t| t.payload.as_str());
    if let Some((prefix, fragment)) = trimmed.split_once('#')
        && is_transfer_url_prefix(prefix)
    {
        let encoded = parse_single_fragment_param(fragment, "message")?;
        if encoded.is_empty() || !encoded.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return None;
        }
        let decoded = decode_b64url_flexible(&encoded)?;
        if decoded.len() > PEER_TRANSFER_LINK_MAX_BYTES {
            return None;
        }
        let message = String::from_utf8(decoded).ok()?;
        let (command, invitation_id) = validate_wire_shape(&message)?;
        return Some(InspectedPeerLink { command, invitation_id, raw_message: message });
    }
    let clean = trimmed.replace("```", "").trim().to_string();
    let (command, invitation_id) = validate_wire_shape(&clean)?;
    Some(InspectedPeerLink { command, invitation_id, raw_message: clean })
}

/// Wrap a valid `/peerpair` or `/peerpair_answer` v3 message as an AY/1 invitation
/// matching iOS/Android `PeerTransferLink.shareURL(for:)`.
pub fn build_peer_transfer_share_url(message: &str) -> Option<String> {
    let trimmed = message.trim();
    if trimmed.len() > PEER_TRANSFER_LINK_MAX_BYTES {
        return None;
    }
    validate_wire_shape(trimmed)?;
    autoyou_connect_wire::ay::issue("l", "peer", trimmed, None, [None; 4], None).ok()
}

/// Opt-in browser fallback for recipients who have no app installed.
pub fn build_clickable_peer_transfer_url(message: &str) -> Option<String> {
    let trimmed = message.trim();
    if trimmed.len() > PEER_TRANSFER_LINK_MAX_BYTES {
        return None;
    }
    validate_wire_shape(trimmed)?;
    Some(format!("https://www.autoyou.me/peer-link/#message={}", URL_SAFE_NO_PAD.encode(trimmed.as_bytes())))
}

// ===========================================================================
// Crypto: Peer Link v3 wire tag + PBKDF2-600k Fernet + z: zlib
// ===========================================================================

fn wire_tag(invitation_id: &str, encrypted: &str, authenticator: &str) -> Result<String, PeerLinkError> {
    if !is_valid_authenticator(authenticator) {
        return Err(PeerLinkError::AuthenticatorRequired);
    }
    let mut hasher = Sha256::new();
    hasher.update(AUTH_CONTEXT);
    hasher.update(authenticator.as_bytes());
    let key_bytes = hasher.finalize();

    let key = hmac::Key::new(hmac::HMAC_SHA256, &key_bytes);
    let material = format!("{WIRE_PREFIX}.{invitation_id}.{encrypted}");
    let tag = hmac::sign(&key, material.as_bytes());
    Ok(URL_SAFE_NO_PAD.encode(tag.as_ref()))
}

fn verify_wire_tag(invitation_id: &str, encrypted: &str, tag: &str, authenticator: &str) -> Result<(), PeerLinkError> {
    let expected = wire_tag(invitation_id, encrypted, authenticator)?;
    if expected.len() == tag.len() && bool::from(expected.as_bytes().ct_eq(tag.as_bytes())) {
        Ok(())
    } else {
        Err(PeerLinkError::AuthenticatorMismatch)
    }
}

fn derive_pbkdf2(authenticator: &str, salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERATIONS).unwrap(),
        salt,
        authenticator.as_bytes(),
        key.as_mut(),
    );
    key
}

/// Seal `plaintext` as `base64url_nopad(salt[16] || fernet_raw_bytes)`, byte-identical to
/// the envelopes used by the desktop and iOS clients.
pub fn encrypt_envelope(plaintext: &str, authenticator: &str) -> Result<String, PeerLinkError> {
    if !is_valid_authenticator(authenticator) {
        return Err(PeerLinkError::AuthenticatorRequired);
    }
    let rng = SystemRandom::new();
    let mut salt = [0u8; SALT_LENGTH];
    let mut iv = [0u8; 16];
    rng.fill(&mut salt).map_err(|_| PeerLinkError::InvalidPayload("CSPRNG failed".into()))?;
    rng.fill(&mut iv).map_err(|_| PeerLinkError::InvalidPayload("CSPRNG failed".into()))?;

    let derived = derive_pbkdf2(authenticator, &salt);
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, &derived[..16]);
    let cipher =
        Aes128::new_from_slice(&derived[16..32]).map_err(|_| PeerLinkError::InvalidPayload("cipher init failed".into()))?;

    let raw = plaintext.as_bytes();
    let pad_len = 16 - (raw.len() % 16);
    let mut buf = Zeroizing::new(Vec::with_capacity(raw.len() + pad_len));
    buf.extend_from_slice(raw);
    buf.resize(raw.len() + pad_len, pad_len as u8);

    let mut prev = iv;
    for chunk in buf.chunks_mut(16) {
        for (b, p) in chunk.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        cipher.encrypt_block(GenericArray::from_mut_slice(chunk));
        prev.copy_from_slice(chunk);
    }

    let ts = (now_epoch_secs().max(0) as u64).to_be_bytes();
    let mut token_body = Vec::with_capacity(1 + 8 + 16 + buf.len());
    token_body.push(0x80);
    token_body.extend_from_slice(&ts);
    token_body.extend_from_slice(&iv);
    token_body.extend_from_slice(&buf);

    let tag = hmac::sign(&signing_key, &token_body);

    let mut out = Vec::with_capacity(SALT_LENGTH + token_body.len() + 32);
    out.extend_from_slice(&salt);
    out.extend_from_slice(&token_body);
    out.extend_from_slice(tag.as_ref());
    Ok(URL_SAFE_NO_PAD.encode(out))
}

/// Decrypt `base64url(salt[16] || fernet_raw_bytes)`, byte-identical to `codec.py::decrypt_envelope`.
pub fn decrypt_envelope(envelope: &str, authenticator: &str) -> Result<String, PeerLinkError> {
    if !is_valid_authenticator(authenticator) {
        return Err(PeerLinkError::AuthenticatorRequired);
    }
    let raw = decode_b64url_flexible(envelope)
        .ok_or_else(|| PeerLinkError::InvalidPayload("The peer message is not a valid envelope.".into()))?;
    // salt(16) + version(1) + ts(8) + iv(16) + >=1 block(16) + hmac(32) = 89 bytes minimum
    if raw.len() < 89 {
        return Err(PeerLinkError::InvalidPayload("The peer message is truncated.".into()));
    }
    let (salt, token) = (&raw[..SALT_LENGTH], &raw[SALT_LENGTH..]);
    if token[0] != 0x80 {
        return Err(PeerLinkError::InvalidPayload("Unsupported Peer Link token version.".into()));
    }
    let body_end = token.len() - 32;
    let signed_part = &token[..body_end];
    let tag = &token[body_end..];
    let iv = &token[9..25];
    let ciphertext = &token[25..body_end];
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(PeerLinkError::InvalidPayload("The peer message block length is invalid.".into()));
    }

    let derived = derive_pbkdf2(authenticator, salt);
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, &derived[..16]);
    hmac::verify(&signing_key, signed_part, tag).map_err(|_| PeerLinkError::AuthenticatorMismatch)?;

    let cipher =
        Aes128::new_from_slice(&derived[16..32]).map_err(|_| PeerLinkError::InvalidPayload("cipher init failed".into()))?;
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    for chunk in plain.chunks_mut(16) {
        let mut current = [0u8; 16];
        current.copy_from_slice(chunk);
        cipher.decrypt_block(GenericArray::from_mut_slice(chunk));
        for (b, p) in chunk.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        prev = current;
    }
    let pad = *plain.last().unwrap_or(&0) as usize;
    if pad == 0 || pad > 16 || pad > plain.len() || !plain[plain.len() - pad..].iter().all(|&b| b as usize == pad) {
        return Err(PeerLinkError::AuthenticatorMismatch);
    }
    let out_len = plain.len() - pad;
    String::from_utf8(plain[..out_len].to_vec())
        .map_err(|_| PeerLinkError::InvalidPayload("The decrypted peer payload is not valid UTF-8.".into()))
}

fn maybe_compress(body: &str) -> String {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    if encoder.write_all(body.as_bytes()).is_ok()
        && let Ok(compressed) = encoder.finish()
    {
        let candidate = format!("z:{}", URL_SAFE_NO_PAD.encode(compressed));
        if candidate.len() < body.len() {
            return candidate;
        }
    }
    body.to_string()
}

fn decompress_if_needed(body: &str) -> Result<String, PeerLinkError> {
    let Some(encoded) = body.strip_prefix("z:") else {
        if body.len() > PEER_MAX_ENVELOPE_BYTES {
            return Err(PeerLinkError::TooLarge);
        }
        return Ok(body.to_string());
    };
    let clean: String = encoded.chars().filter(|c| !c.is_whitespace()).collect();
    let compressed = decode_b64url_flexible(&clean)
        .or_else(|| STANDARD.decode(&clean).ok())
        .ok_or_else(|| PeerLinkError::InvalidPayload("Unable to decode compressed peer payload.".into()))?;

    let mut decoder = ZlibDecoder::new(&compressed[..]);
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = decoder.read(&mut buf).map_err(|_| PeerLinkError::InvalidPayload("Unable to decompress peer payload.".into()))?;
        if n == 0 {
            break;
        }
        if out.len() + n > PEER_MAX_ENVELOPE_BYTES {
            return Err(PeerLinkError::TooLarge);
        }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(out).map_err(|_| PeerLinkError::InvalidPayload("Decompressed peer payload was not UTF-8.".into()))
}

// ===========================================================================
// PeerPairCodec (Offer / Answer / Reject build & parse)
// ===========================================================================

pub struct PeerPairCodec;

impl PeerPairCodec {
    pub fn build_offer_text(envelope: &PeerOfferEnvelope, authenticator: &str) -> Result<String, PeerLinkError> {
        validate_offer(envelope, now_epoch_secs())?;
        let json_str = serde_json::to_string(envelope).map_err(|e| PeerLinkError::InvalidPayload(e.to_string()))?;
        let encrypted = encrypted_body(&json_str, authenticator)?;
        build_wire(COMMAND_OFFER, &envelope.invitation_id, &encrypted, authenticator)
    }

    pub fn build_answer_text(envelope: &PeerAnswerEnvelope, authenticator: &str) -> Result<String, PeerLinkError> {
        validate_answer(envelope, now_epoch_secs())?;
        let json_str = serde_json::to_string(envelope).map_err(|e| PeerLinkError::InvalidPayload(e.to_string()))?;
        let encrypted = encrypted_body(&json_str, authenticator)?;
        build_wire(COMMAND_ANSWER, &envelope.invitation_id, &encrypted, authenticator)
    }

    pub fn parse_offer_text(raw: &str, authenticator: &str) -> Result<PeerOfferEnvelope, PeerLinkError> {
        Self::parse_offer_text_at(raw, authenticator, now_epoch_secs())
    }

    pub fn parse_offer_text_at(raw: &str, authenticator: &str, now: i64) -> Result<PeerOfferEnvelope, PeerLinkError> {
        let unwrapped = unwrap_incoming(raw, COMMAND_OFFER)?;
        let (invitation_id, tag, encrypted) = split_wire(&unwrapped, COMMAND_OFFER)?;
        verify_wire_tag(&invitation_id, &encrypted, &tag, authenticator)?;
        let payload = decode_json(&encrypted, authenticator)?;
        validate_common(&payload, now)?;
        let envelope: PeerOfferEnvelope =
            serde_json::from_value(payload).map_err(|e| PeerLinkError::InvalidPayload(format!("Invalid offer: {e}")))?;
        validate_offer(&envelope, now)?;
        if !bool::from(envelope.invitation_id.as_bytes().ct_eq(invitation_id.as_bytes())) {
            return Err(PeerLinkError::InvalidPayload("The peer invitation id is invalid.".into()));
        }
        Ok(envelope)
    }

    pub fn parse_answer_text(
        raw: &str,
        authenticator: &str,
        expected_invitation_id: Option<&str>,
        expected_offer_nonce: Option<&str>,
    ) -> Result<PeerAnswerResult, PeerLinkError> {
        Self::parse_answer_text_at(raw, authenticator, expected_invitation_id, expected_offer_nonce, now_epoch_secs())
    }

    pub fn parse_answer_text_at(
        raw: &str,
        authenticator: &str,
        expected_invitation_id: Option<&str>,
        expected_offer_nonce: Option<&str>,
        now: i64,
    ) -> Result<PeerAnswerResult, PeerLinkError> {
        let unwrapped = unwrap_incoming(raw, COMMAND_ANSWER)?;
        let (invitation_id, tag, encrypted) = split_wire(&unwrapped, COMMAND_ANSWER)?;
        if let Some(expected) = expected_invitation_id
            && !bool::from(invitation_id.as_bytes().ct_eq(expected.as_bytes()))
        {
            return Err(PeerLinkError::WrongInvitation);
        }
        verify_wire_tag(&invitation_id, &encrypted, &tag, authenticator)?;
        let payload = decode_json(&encrypted, authenticator)?;
        validate_common(&payload, now)?;
        let body_id = payload.get("invitation_id").and_then(Value::as_str).unwrap_or_default();
        if !bool::from(body_id.as_bytes().ct_eq(invitation_id.as_bytes())) {
            return Err(PeerLinkError::InvalidPayload("The peer reply invitation id is invalid.".into()));
        }
        if let Some(expected_nonce) = expected_offer_nonce {
            let body_nonce = payload.get("offer_nonce").and_then(Value::as_str).unwrap_or_default();
            if !bool::from(body_nonce.as_bytes().ct_eq(expected_nonce.as_bytes())) {
                return Err(PeerLinkError::WrongInvitation);
            }
        }
        if payload.get("rejected").and_then(Value::as_bool) == Some(true) {
            let reason = payload
                .get("reason")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("The other device declined.");
            return Ok(PeerAnswerResult::Rejected(reason.to_string()));
        }
        let envelope: PeerAnswerEnvelope =
            serde_json::from_value(payload).map_err(|e| PeerLinkError::InvalidPayload(format!("Invalid answer: {e}")))?;
        validate_answer(&envelope, now)?;
        Ok(PeerAnswerResult::Accepted(Box::new(envelope)))
    }
}

fn unwrap_incoming(raw: &str, expected_command: &str) -> Result<String, PeerLinkError> {
    if let Some(inspected) = inspect_peer_link_input(raw) {
        if inspected.command == expected_command {
            return Ok(inspected.raw_message);
        }
        return Err(PeerLinkError::MalformedCommand);
    }
    let clean = raw.replace("```", "").trim().to_string();
    if clean.len() > PEER_MAX_SIGNALING_BYTES {
        return Err(PeerLinkError::TooLarge);
    }
    if clean.starts_with(expected_command) { Ok(clean) } else { Err(PeerLinkError::MalformedCommand) }
}

fn split_wire(text: &str, command: &str) -> Result<(String, String, String), PeerLinkError> {
    if text.len() > PEER_MAX_SIGNALING_BYTES {
        return Err(PeerLinkError::TooLarge);
    }
    let trimmed = text.replace("```", "").trim().to_string();
    let Some(rest) = trimmed.strip_prefix(command) else {
        return Err(PeerLinkError::MalformedCommand);
    };
    let body = rest.trim_start();
    if body.is_empty() {
        return Err(PeerLinkError::MalformedCommand);
    }
    let parts: Vec<&str> = body.splitn(4, '.').collect();
    if parts.len() != 4 || parts[0] != WIRE_PREFIX || parts.iter().any(|p| p.is_empty()) {
        return Err(PeerLinkError::InvalidWire);
    }
    if uuid::Uuid::parse_str(parts[1]).is_err() {
        return Err(PeerLinkError::InvalidPayload("The peer invitation id is invalid.".into()));
    }
    Ok((parts[1].to_string(), parts[2].to_string(), parts[3].to_string()))
}

fn build_wire(command: &str, invitation_id: &str, encrypted: &str, authenticator: &str) -> Result<String, PeerLinkError> {
    let tag = wire_tag(invitation_id, encrypted, authenticator)?;
    Ok(format!("{command}\n{WIRE_PREFIX}.{invitation_id}.{tag}.{encrypted}"))
}

fn encrypted_body(json_text: &str, authenticator: &str) -> Result<String, PeerLinkError> {
    if !is_valid_authenticator(authenticator) {
        return Err(PeerLinkError::AuthenticatorRequired);
    }
    if json_text.len() > PEER_MAX_ENVELOPE_BYTES {
        return Err(PeerLinkError::TooLarge);
    }
    let compacted = maybe_compress(json_text);
    encrypt_envelope(&compacted, authenticator)
}

fn decode_json(encrypted: &str, authenticator: &str) -> Result<Value, PeerLinkError> {
    let decrypted = decrypt_envelope(encrypted, authenticator)?;
    if decrypted.len() > PEER_MAX_ENVELOPE_BYTES {
        return Err(PeerLinkError::TooLarge);
    }
    let body = decompress_if_needed(&decrypted)?;
    let val: Value =
        serde_json::from_str(&body).map_err(|_| PeerLinkError::InvalidPayload("The peer message is not valid JSON.".into()))?;
    if !val.is_object() {
        return Err(PeerLinkError::InvalidPayload("The peer message must contain an object.".into()));
    }
    Ok(val)
}

fn validate_common(payload: &Value, now: i64) -> Result<(), PeerLinkError> {
    let protocol = payload.get("protocol").and_then(Value::as_u64).unwrap_or(0) as u32;
    if protocol != PEER_LINK_PROTOCOL_VERSION {
        return Err(PeerLinkError::UnsupportedVersion(protocol));
    }
    let invitation_id = payload.get("invitation_id").and_then(Value::as_str).unwrap_or_default();
    if invitation_id.len() > 64 || uuid::Uuid::parse_str(invitation_id).is_err() {
        return Err(PeerLinkError::InvalidPayload("The peer invitation id is invalid.".into()));
    }
    let offer_nonce = payload.get("offer_nonce").and_then(Value::as_str).unwrap_or_default();
    if offer_nonce.is_empty() || offer_nonce.len() > 128 {
        return Err(PeerLinkError::InvalidPayload("The peer invitation nonce is invalid.".into()));
    }
    let issued_at = payload.get("issued_at").and_then(Value::as_i64).unwrap_or(0);
    let expires_at = payload.get("expires_at").and_then(Value::as_i64).unwrap_or(0);
    if issued_at <= 0 || expires_at <= issued_at {
        return Err(PeerLinkError::InvalidPayload("The peer invitation timestamps are invalid.".into()));
    }
    if expires_at - issued_at > PEER_INVITATION_LIFETIME_SECONDS {
        return Err(PeerLinkError::InvalidPayload("The peer invitation lifetime is invalid.".into()));
    }
    if issued_at > now + PEER_INVITATION_CLOCK_SKEW_SECONDS {
        return Err(PeerLinkError::InvalidPayload("The peer invitation is not active yet.".into()));
    }
    if expires_at < now - PEER_INVITATION_CLOCK_SKEW_SECONDS {
        return Err(PeerLinkError::InvalidPayload("The peer invitation has expired. Generate a new one and try again.".into()));
    }
    Ok(())
}

fn validate_offer(envelope: &PeerOfferEnvelope, now: i64) -> Result<(), PeerLinkError> {
    let val = serde_json::to_value(envelope).map_err(|e| PeerLinkError::InvalidPayload(e.to_string()))?;
    validate_common(&val, now)?;
    if envelope.offer.kind != "offer" || envelope.offer.sdp.is_empty() {
        return Err(PeerLinkError::InvalidPayload("The peer invitation does not contain an offer.".into()));
    }
    if envelope.device_id.is_empty() || envelope.device_id.len() > 256 {
        return Err(PeerLinkError::InvalidPayload("The peer device id is invalid.".into()));
    }
    if envelope.device_name.len() > 128 || envelope.platform.len() > 32 {
        return Err(PeerLinkError::InvalidPayload("The peer device identity is too long.".into()));
    }
    if envelope.ice_servers.len() > 16 || envelope.candidates.len() > 256 {
        return Err(PeerLinkError::InvalidPayload("The peer invitation contains too many connection helpers.".into()));
    }
    if envelope.requested.is_empty()
        || envelope.requested.len() > KNOWN_CAPABILITIES.len()
        || envelope.requested.iter().any(|c| !KNOWN_CAPABILITIES.contains(&c.as_str()))
    {
        return Err(PeerLinkError::InvalidPayload("The peer invitation requests invalid access.".into()));
    }
    Ok(())
}

fn validate_answer(envelope: &PeerAnswerEnvelope, now: i64) -> Result<(), PeerLinkError> {
    let val = serde_json::to_value(envelope).map_err(|e| PeerLinkError::InvalidPayload(e.to_string()))?;
    validate_common(&val, now)?;
    if envelope.answer_nonce.is_empty() || envelope.answer_nonce.len() > 128 {
        return Err(PeerLinkError::InvalidPayload("The peer reply nonce is invalid.".into()));
    }
    if envelope.answer.kind != "answer" || envelope.answer.sdp.is_empty() {
        return Err(PeerLinkError::InvalidPayload("The peer reply does not contain an answer.".into()));
    }
    if !matches!(envelope.mode.as_str(), "direct" | "relay")
        || !(1..=32).contains(&envelope.hop)
        || (envelope.mode == "relay" && envelope.hop != 1)
    {
        return Err(PeerLinkError::InvalidPayload("The peer reply mode or distance is invalid.".into()));
    }
    if envelope.link_id.is_empty() || envelope.link_id.len() > 128 {
        return Err(PeerLinkError::InvalidPayload("The peer reply link id is invalid.".into()));
    }
    if envelope.capabilities.len() > KNOWN_CAPABILITIES.len()
        || envelope.capabilities.iter().any(|c| !KNOWN_CAPABILITIES.contains(&c.as_str()))
    {
        return Err(PeerLinkError::InvalidPayload("The peer reply grants invalid access.".into()));
    }
    if envelope.candidates.len() > 256 {
        return Err(PeerLinkError::InvalidPayload("The peer reply contains too many connection candidates.".into()));
    }
    Ok(())
}

// ===========================================================================
// ICE & SDP helpers
// ===========================================================================

/// Union two ICE rosters (`own` first), keeping the first entry per URL.
pub fn merge_ice_servers(own: &[IceServerSpec], peer: &[IceServerSpec]) -> Vec<IceServerSpec> {
    let mut merged = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for server in own.iter().chain(peer.iter()) {
        let mut fresh = Vec::new();
        for url in &server.urls {
            let trimmed = url.trim();
            if trimmed.is_empty() || seen.contains(trimmed) || fresh.iter().any(|u| u == trimmed) {
                continue;
            }
            fresh.push(trimmed.to_string());
        }
        if fresh.is_empty() {
            continue;
        }
        for u in &fresh {
            seen.insert(u.clone());
        }
        merged.push(IceServerSpec { urls: fresh, username: server.username.clone(), credential: server.credential.clone() });
    }
    merged
}

/// Extract `a=candidate:...` lines from an SDP together with each m-line's `sdpMid` and `sdpMLineIndex`.
pub fn candidates_from_sdp(sdp: &str) -> Vec<PeerCandidate> {
    let mut out: Vec<PeerCandidate> = Vec::new();
    let mut section_start = 0;
    let mut current_mline: Option<u16> = None;
    let mut current_mid: Option<String> = None;
    for raw_line in sdp.lines() {
        let line = raw_line.trim();
        if line.starts_with("m=") {
            if current_mline.is_some() {
                section_start = out.len();
            }
            current_mline = Some(current_mline.map_or(0, |n| n.saturating_add(1)));
            current_mid = None;
        } else if let Some(mid) = line.strip_prefix("a=mid:")
            && current_mid.is_none()
        {
            current_mid = Some(mid.trim().to_string());
            // A media section can list candidates before its mid attribute.
            for candidate in &mut out[section_start..] {
                candidate.sdp_mid.clone_from(&current_mid);
            }
        } else if let Some(cand) = line.strip_prefix("a=candidate:") {
            out.push(PeerCandidate {
                candidate: format!("candidate:{cand}"),
                sdp_mid: current_mid.clone(),
                sdp_mline_index: current_mline.or(Some(0)),
            });
        }
    }
    out
}

// ===========================================================================
// Replay Guard + Host/Client WebRTC Handshake
// ===========================================================================

#[derive(Default)]
struct ReplayLedger {
    seen: HashMap<String, i64>,
}

impl ReplayLedger {
    fn check_and_record(&mut self, invitation_id: &str, expires_at: i64, now: i64) -> bool {
        self.seen.retain(|_, &mut exp| exp >= now - PEER_INVITATION_CLOCK_SKEW_SECONDS);
        if self.seen.contains_key(invitation_id) {
            return false;
        }
        self.seen.insert(invitation_id.to_string(), expires_at);
        true
    }
}

/// Result of accepting an inbound `/peerpair` offer on this device.
#[derive(Debug, Clone)]
pub struct PeerLinkAccepted {
    pub reply_command: String,
    pub share_url: Option<String>,
    pub link_id: String,
    pub peer_device_id: String,
    pub peer_name: String,
    pub peer_platform: String,
    pub mode: String,
    pub capabilities: Vec<String>,
}

/// Active outbound Peer Link offer awaiting the peer's `/peerpair_answer`.
pub struct PendingPeerLinkOffer {
    pub peer: Arc<RtcPeer>,
    pub authenticator: Zeroizing<String>,
    pub invitation_id: String,
    pub offer_nonce: String,
    pub expires_at: i64,
}

/// Result of creating an outbound `/peerpair` offer from this device.
pub struct PeerLinkCreatedOffer {
    pub command: String,
    pub share_url: Option<String>,
    pub authenticator: String,
    pub key_share_url: Option<String>,
    pub invitation_id: String,
    pub pending: PendingPeerLinkOffer,
}

pub struct PeerLinkEngine {
    ice_profile: Option<std::path::PathBuf>,
    replay: Mutex<ReplayLedger>,
    active_peers: Mutex<HashMap<String, Arc<RtcPeer>>>,
}

impl Default for PeerLinkEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerLinkEngine {
    pub fn new() -> Self {
        Self::with_profile(None)
    }

    pub fn with_profile(ice_profile: Option<std::path::PathBuf>) -> Self {
        Self { ice_profile, replay: Mutex::new(ReplayLedger::default()), active_peers: Mutex::new(HashMap::new()) }
    }

    /// Host/Answerer role: verify & decrypt an incoming `/peerpair` offer (raw command or
    /// `https://www.autoyou.me/peer-link/#message=...` link), answer over pure-Rust DTLS 1.3/1.2
    /// WebRTC, wait in the background for the `"chat"` DataChannel, and emit the encrypted
    /// `/peerpair_answer` reply (+ universal link) for the user to send back!
    #[allow(clippy::too_many_arguments)]
    pub async fn accept_offer(
        &self,
        raw_input: &str,
        authenticator: &str,
        local_device_id: &str,
        local_device_name: &str,
        own_ice_servers: &[IceServerSpec],
        loopback_only: bool,
        incoming_tx: mpsc::Sender<IncomingPairedSession>,
    ) -> Result<PeerLinkAccepted, PeerLinkError> {
        let key = extract_peer_authenticator(authenticator).ok_or(PeerLinkError::AuthenticatorRequired)?;
        let offer = PeerPairCodec::parse_offer_text(raw_input, &key)?;

        {
            let mut ledger = self.replay.lock().unwrap_or_else(|p| p.into_inner());
            if !ledger.check_and_record(&offer.invitation_id, offer.expires_at, now_epoch_secs()) {
                return Err(PeerLinkError::ReplayedInvitation);
            }
        }

        let peer_ice_val = Value::Array(offer.ice_servers.clone());
        let peer_ice = parse_ice_servers_value(Some(&peer_ice_val));
        let ice_servers = merge_ice_servers(own_ice_servers, &peer_ice);
        let rtc_cfg = RtcPeerConfig {
            ice_profile: self.ice_profile.clone(),
            ice_servers,
            local_ice: true,
            udp_addrs: if loopback_only { vec!["127.0.0.1:0".into()] } else { vec!["0.0.0.0:0".into()] },
            dtls_policy: DtlsPolicy::AutoPrefer13,
        };

        let (peer, answer_sdp) =
            RtcPeer::accept_peer_link_offer(&rtc_cfg, &offer.offer.sdp).await.map_err(PeerLinkError::WebRtc)?;
        let peer = Arc::new(peer);

        for cand in &offer.candidates {
            if !cand.candidate.trim().is_empty() {
                peer.add_remote_candidate(&cand.candidate).await;
            }
        }

        let link_id = format!("pl-{}", uuid::Uuid::new_v4().simple());
        let mut capabilities: Vec<String> = ["browser", "chat", "peer_media"]
            .into_iter()
            .filter(|cap| offer.requested.iter().any(|r| r == cap))
            .map(str::to_string)
            .collect();
        if capabilities.is_empty() {
            capabilities.push("chat".into());
        }
        capabilities.sort();

        let now = now_epoch_secs();
        let answer_envelope = PeerAnswerEnvelope {
            protocol: PEER_LINK_PROTOCOL_VERSION,
            answer: PeerSdp { kind: "answer".into(), sdp: answer_sdp.clone() },
            candidates: candidates_from_sdp(&answer_sdp),
            device_id: local_device_id.to_string(),
            device_name: local_device_name.to_string(),
            platform: current_platform_name().into(),
            mode: "direct".into(),
            hop: 1,
            capabilities: capabilities.clone(),
            upstream_name: None,
            link_id: link_id.clone(),
            invitation_id: offer.invitation_id.clone(),
            offer_nonce: offer.offer_nonce.clone(),
            answer_nonce: generate_nonce()?,
            issued_at: now,
            expires_at: now + PEER_INVITATION_LIFETIME_SECONDS,
        };

        let reply_command = PeerPairCodec::build_answer_text(&answer_envelope, &key)?;
        let share_url = build_peer_transfer_share_url(&reply_command);

        {
            let mut active = self.active_peers.lock().unwrap_or_else(|p| p.into_inner());
            active.retain(|_, p| !p.is_closed());
            active.insert(link_id.clone(), peer.clone());
        }

        let peer_name =
            if offer.device_name.trim().is_empty() { "AutoYou device".to_string() } else { offer.device_name.trim().to_string() };
        let welcome_payload = json!({
            "event": "peer_welcome",
            "protocol": PEER_LINK_PROTOCOL_VERSION,
            "mode": "direct",
            "hop": 1,
            "capabilities": capabilities,
            "host_name": local_device_name,
            "upstream_name": Value::Null,
            "link_id": link_id,
            "call_signaling": "media_signal",
        });

        let peer_wait = peer.clone();
        let lid_wait = link_id.clone();
        let sender_wait = peer_name.clone();
        tokio::spawn(async move {
            let wait_res =
                tokio::time::timeout(Duration::from_secs(PEER_HANDSHAKE_WAIT_SECONDS), peer_wait.next_incoming_channel()).await;
            if let Ok(Some(channel)) = wait_res {
                let _ = incoming_tx
                    .send(IncomingPairedSession {
                        session_id: lid_wait,
                        sender_key: sender_wait,
                        pairing_mode: "peer_link".into(),
                        peer: peer_wait,
                        channel,
                        peer_welcome: Some(welcome_payload),
                    })
                    .await;
            } else {
                peer_wait.close();
            }
        });

        Ok(PeerLinkAccepted {
            reply_command,
            share_url,
            link_id,
            peer_device_id: offer.device_id,
            peer_name,
            peer_platform: offer.platform,
            mode: "direct".into(),
            capabilities,
        })
    }

    /// Guest/Offerer role step 1: create an outbound `/peerpair` offer + shareable universal link.
    pub async fn create_offer(
        authenticator: Option<&str>,
        local_device_id: &str,
        local_device_name: &str,
        own_ice_servers: &[IceServerSpec],
        loopback_only: bool,
    ) -> Result<PeerLinkCreatedOffer, PeerLinkError> {
        Self::new().offer(authenticator, local_device_id, local_device_name, own_ice_servers, loopback_only).await
    }

    pub async fn offer(
        &self,
        authenticator: Option<&str>,
        local_device_id: &str,
        local_device_name: &str,
        own_ice_servers: &[IceServerSpec],
        loopback_only: bool,
    ) -> Result<PeerLinkCreatedOffer, PeerLinkError> {
        let key = match authenticator.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => extract_peer_authenticator(raw).ok_or(PeerLinkError::AuthenticatorRequired)?,
            None => generate_authenticator()?,
        };
        let rtc_cfg = RtcPeerConfig {
            ice_servers: own_ice_servers.to_vec(),
            ice_profile: self.ice_profile.clone(),
            local_ice: true,
            udp_addrs: if loopback_only { vec!["127.0.0.1:0".into()] } else { vec!["0.0.0.0:0".into()] },
            dtls_policy: DtlsPolicy::AutoPrefer13,
        };
        let (peer, offer_sdp) = RtcPeer::create_peer_link_offer(&rtc_cfg, &[DataChannelSpec::reliable(CHAT_CHANNEL_LABEL)])
            .await
            .map_err(PeerLinkError::WebRtc)?;
        let peer = Arc::new(peer);

        let now = now_epoch_secs();
        let invitation_id = uuid::Uuid::new_v4().to_string();
        let offer_nonce = generate_nonce()?;
        let ice_json: Vec<Value> = own_ice_servers
            .iter()
            .filter(|s| s.username.is_empty() && s.credential.is_empty())
            .map(|s| json!({"urls": s.urls}))
            .collect();

        let envelope = PeerOfferEnvelope {
            protocol: PEER_LINK_PROTOCOL_VERSION,
            offer: PeerSdp { kind: "offer".into(), sdp: offer_sdp.clone() },
            ice_servers: ice_json,
            candidates: candidates_from_sdp(&offer_sdp),
            device_id: local_device_id.to_string(),
            device_name: local_device_name.to_string(),
            platform: current_platform_name().into(),
            requested: vec!["browser".into(), "chat".into(), "downstream_media".into(), "peer_media".into()],
            prefer_direct: true,
            invitation_id: invitation_id.clone(),
            offer_nonce: offer_nonce.clone(),
            issued_at: now,
            expires_at: now + PEER_INVITATION_LIFETIME_SECONDS,
        };

        let command = PeerPairCodec::build_offer_text(&envelope, &key)?;
        let share_url = build_peer_transfer_share_url(&command);
        let key_share_url = build_peer_authenticator_share_url(&key);

        Ok(PeerLinkCreatedOffer {
            command,
            share_url,
            authenticator: key.clone(),
            key_share_url,
            invitation_id: invitation_id.clone(),
            pending: PendingPeerLinkOffer {
                peer,
                authenticator: Zeroizing::new(key),
                invitation_id,
                offer_nonce,
                expires_at: now + PEER_INVITATION_LIFETIME_SECONDS,
            },
        })
    }

    /// Guest/Offerer role step 2: apply `/peerpair_answer` (raw or link), wait for `"chat"` channel,
    /// and return an `AutoPairClientResult` ready for `Engine::attach_paired_client_session`.
    pub async fn complete_answer(
        answer_raw: &str,
        pending: PendingPeerLinkOffer,
        connect_timeout: Duration,
    ) -> Result<AutoPairClientResult, PeerLinkError> {
        let parsed = PeerPairCodec::parse_answer_text(
            answer_raw,
            &pending.authenticator,
            Some(&pending.invitation_id),
            Some(&pending.offer_nonce),
        )?;
        let answer = match parsed {
            PeerAnswerResult::Rejected(reason) => {
                pending.peer.close();
                return Err(PeerLinkError::InvalidPayload(format!("The other device declined: {reason}")));
            }
            PeerAnswerResult::Accepted(env) => *env,
        };
        Self::complete_parsed_answer(answer, pending, connect_timeout).await
    }

    /// Finish establishing the `"chat"` DataChannel from an already-validated [`PeerAnswerEnvelope`].
    pub async fn complete_parsed_answer(
        answer: PeerAnswerEnvelope,
        pending: PendingPeerLinkOffer,
        connect_timeout: Duration,
    ) -> Result<AutoPairClientResult, PeerLinkError> {
        pending.peer.accept_answer(&answer.answer.sdp).await.map_err(PeerLinkError::WebRtc)?;
        for cand in &answer.candidates {
            if !cand.candidate.trim().is_empty() {
                pending.peer.add_remote_candidate(&cand.candidate).await;
            }
        }
        let channel = pending
            .peer
            .channel_by_label(CHAT_CHANNEL_LABEL)
            .await
            .ok_or_else(|| PeerLinkError::WebRtc("missing chat data channel".into()))?;
        tokio::time::timeout(connect_timeout, channel.wait_open())
            .await
            .map_err(|_| PeerLinkError::WebRtc("timed out waiting for peer data channel".into()))?
            .map_err(PeerLinkError::WebRtc)?;

        let server_name = if answer.device_name.trim().is_empty() {
            "AutoYou device".to_string()
        } else {
            answer.device_name.trim().to_string()
        };
        let server_id = format!("peer-{}", answer.device_id);
        Ok(AutoPairClientResult {
            peer: pending.peer,
            channel,
            session_id: answer.link_id,
            server_name,
            server_id,
            server_identity_key: Some(format!("peer:{}", answer.device_id)),
            pairing_mode: "peer_link".into(),
            cpace_session: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mobile_candidate_fields_survive_late_and_absent_mids() {
        let sdp = concat!(
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\n",
            "a=candidate:first\r\na=mid:voice\r\n",
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n",
            "a=mid:data\r\na=candidate:second\r\n",
            "m=video 9 UDP/TLS/RTP/SAVPF 96\r\na=candidate:third\r\n",
        );
        let values = serde_json::to_value(candidates_from_sdp(sdp)).unwrap();
        assert_eq!(values[0]["sdpMid"], "voice");
        assert_eq!(values[1]["sdpMid"], "data");
        assert_eq!(values[1]["sdpMLineIndex"], 1);
        assert_eq!(values[2].get("sdpMid"), Some(&Value::Null));
        assert_eq!(values[2]["sdpMLineIndex"], 2);
        let older: PeerCandidate = serde_json::from_value(serde_json::json!({"candidate":"candidate:legacy"})).unwrap();
        let encoded = serde_json::to_value(older).unwrap();
        assert_eq!(encoded.get("sdpMid"), Some(&Value::Null));
        assert_eq!(encoded.get("sdpMLineIndex"), Some(&Value::Null));
    }

    #[test]
    fn codec_round_trip_and_share_url_parity() {
        let key = generate_authenticator().expect("key");
        assert!(is_valid_authenticator(&key));
        let key_url = build_peer_authenticator_share_url(&key).expect("key url");
        assert_eq!(extract_peer_authenticator(&key_url).as_deref(), Some(key.as_str()));
        assert!(extract_peer_authenticator("https://evil.example/peer-link/#key=abc").is_none());

        let now = now_epoch_secs();
        let inv_id = uuid::Uuid::new_v4().to_string();
        let offer = PeerOfferEnvelope {
            protocol: PEER_LINK_PROTOCOL_VERSION,
            offer: PeerSdp { kind: "offer".into(), sdp: "v=0\r\nm=application 9 UDP/DTLS/SCTP webrtc-datachannel\r\n".into() },
            ice_servers: vec![json!({"urls": ["stun:stun.example.invalid:3478"]})],
            candidates: vec![],
            device_id: "synth-device-1".into(),
            device_name: "Synthetic Phone".into(),
            platform: "ios".into(),
            requested: vec!["chat".into(), "peer_media".into()],
            prefer_direct: true,
            invitation_id: inv_id.clone(),
            offer_nonce: "nonce-synth-123".into(),
            issued_at: now,
            expires_at: now + PEER_INVITATION_LIFETIME_SECONDS,
        };

        let wire = PeerPairCodec::build_offer_text(&offer, &key).expect("build offer");
        assert!(wire.starts_with("/peerpair\nv3."));
        let share_url = build_peer_transfer_share_url(&wire).expect("share url");
        assert!(share_url.starts_with("ay://l#1.l."));
        assert_eq!(inspect_peer_link_input(&build_clickable_peer_transfer_url(&wire).unwrap()).unwrap().raw_message, wire);

        let inspected = inspect_peer_link_input(&share_url).expect("inspect url");
        assert_eq!(inspected.command, COMMAND_OFFER);
        assert_eq!(inspected.invitation_id, inv_id);
        assert_eq!(inspected.raw_message, wire);

        let parsed = PeerPairCodec::parse_offer_text(&share_url, &key).expect("parse offer from url");
        assert_eq!(parsed.device_id, "synth-device-1");
        assert_eq!(parsed.device_name, "Synthetic Phone");
        assert_eq!(parsed.invitation_id, inv_id);

        let wrong_key = generate_authenticator().expect("wrong key");
        assert!(matches!(PeerPairCodec::parse_offer_text(&share_url, &wrong_key), Err(PeerLinkError::AuthenticatorMismatch)));
    }

    #[test]
    fn reject_untrusted_transfer_links() {
        let key = generate_authenticator().expect("key");
        let now = now_epoch_secs();
        let offer = PeerOfferEnvelope {
            protocol: PEER_LINK_PROTOCOL_VERSION,
            offer: PeerSdp { kind: "offer".into(), sdp: "v=0\r\n".into() },
            ice_servers: vec![],
            candidates: vec![],
            device_id: "synth-device-2".into(),
            device_name: "Device".into(),
            platform: "android".into(),
            requested: vec!["chat".into()],
            prefer_direct: true,
            invitation_id: uuid::Uuid::new_v4().to_string(),
            offer_nonce: "nonce-2".into(),
            issued_at: now,
            expires_at: now + 300,
        };
        let wire = PeerPairCodec::build_offer_text(&offer, &key).expect("wire");
        let enc = URL_SAFE_NO_PAD.encode(wire.as_bytes());
        assert!(inspect_peer_link_input(&format!("https://evil.test/peer-link/#message={enc}")).is_none());
        assert!(inspect_peer_link_input(&format!("https://www.autoyou.me/peer-link/?message={enc}")).is_none());
        assert!(inspect_peer_link_input(&format!("https://www.autoyou.me/peer-link/#message={enc}&extra=1")).is_none());
        assert!(inspect_peer_link_input(&format!("autoyou://peer/connect#message={enc}")).is_some());
    }

    #[tokio::test]
    async fn peer_link_end_to_end_webrtc_dtls13_loopback() {
        round_trip(Duration::ZERO).await;
    }

    #[tokio::test]
    #[ignore = "requires a disposable, authenticated local TURN service and a private ICE file under AUTOYOU_TEST_ROOT"]
    async fn private_turn_candidate_without_exporting_credentials() {
        assert!(std::env::var_os("AUTOYOU_TEST_ROOT").is_some());
        let ice_profile = std::env::var_os("AUTOYOU_TEST_ICE_PROFILE").map(std::path::PathBuf::from);
        let list = autoyou_connect_webrtc::ice::for_profile(ice_profile.as_deref()).unwrap().expect("missing private ICE file");
        assert_eq!(list.len(), 1);
        let server = &list[0];
        assert!(!server.username.is_empty() && !server.credential.is_empty());
        assert!(server.urls.iter().all(|url| url.starts_with("turn:127.0.0.1:")));
        let created =
            PeerLinkEngine::with_profile(ice_profile).offer(None, "peer-1", "Packet Raccoon", &[], false).await.unwrap();
        let offer = PeerPairCodec::parse_offer_text(&created.command, &created.authenticator).unwrap();
        let actual = serde_json::to_string(&offer).unwrap();
        assert!(offer.ice_servers.is_empty());
        assert!(!actual.contains(&server.username));
        assert!(!actual.contains(&server.credential));
        assert!(offer.offer.sdp.contains(" typ relay"));
        created.pending.peer.close();
    }

    #[tokio::test]
    #[ignore = "real 45-second copy and paste delay, exercised in Linux CI"]
    async fn peer_link_delayed_manual_reply() {
        round_trip(Duration::from_secs(45)).await;
    }

    async fn round_trip(reply_delay: Duration) {
        let host_engine = PeerLinkEngine::new();
        let (tx, mut rx) = mpsc::channel(4);

        let created = PeerLinkEngine::create_offer(None, "guest-dev-1", "Guest Synth", &[], true).await.expect("create offer");
        let share_url = created.share_url.clone().expect("share url");

        let accepted = host_engine
            .accept_offer(&share_url, &created.authenticator, "host-dev-1", "Host Synth", &[], true, tx)
            .await
            .expect("accept offer");
        let answer_url = accepted.share_url.clone().expect("answer url");

        // Replay must be rejected
        let (tx2, _) = mpsc::channel(1);
        assert!(matches!(
            host_engine.accept_offer(&share_url, &created.authenticator, "host-dev-1", "Host Synth", &[], true, tx2).await,
            Err(PeerLinkError::ReplayedInvitation)
        ));

        if !reply_delay.is_zero() {
            tokio::time::sleep(reply_delay).await;
        }
        let client_res = PeerLinkEngine::complete_answer(&answer_url, created.pending, Duration::from_secs(15))
            .await
            .expect("complete answer");
        let incoming =
            tokio::time::timeout(Duration::from_secs(15), rx.recv()).await.expect("incoming timeout").expect("incoming session");

        assert_eq!(incoming.pairing_mode, "peer_link");
        assert!(incoming.peer_welcome.is_some());
        client_res.channel.send_text("ping-from-guest").await.expect("send");
        let received =
            tokio::time::timeout(Duration::from_secs(5), incoming.channel.recv()).await.expect("recv timeout").expect("msg");
        assert_eq!(received.data.as_ref(), b"ping-from-guest");

        client_res.peer.close();
        incoming.peer.close();
    }
}
