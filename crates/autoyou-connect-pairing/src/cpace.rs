// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust byte-compatible implementation of AutoYou's `cpace1` balanced PAKE.
//!
//! Uses Ristretto255 (`curve25519-dalek`), BLAKE2b (`blake2`), and
//! XChaCha20-Poly1305 (`chacha20poly1305`) with zero C / libsodium deps.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use blake2::digest::consts::U32;
use blake2::{Blake2b, Blake2b512, Digest};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Map, Value, json};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const CPACE_HELLO_PREFIX: &str = "cpace1-hello:";
pub const CPACE_HELLO_ANSWER_PREFIX: &str = "cpace1-hello-answer:";
pub const CPACE_MESSAGE_PREFIX: &str = "cpace1:";

const SID_LENGTH: usize = 16;
const NONCE_LENGTH: usize = 24;
const SESSION_KEY_LENGTH: usize = 32;
const DSI: &[u8] = b"AutoYou-CPace-v1";
const HASH_BLOCK_SIZE: usize = 128;

#[derive(Debug, thiserror::Error)]
pub enum CPaceError {
    #[error("invalid CPace envelope: {0}")]
    Invalid(String),
    #[error("CPace authentication or decryption failed")]
    Crypto,
}

/// Client-side state kept between sending `/autopair_hello` and receiving the answer.
#[derive(Clone)]
pub struct CPaceClientHandshake {
    pub purpose: String,
    pub sid: [u8; SID_LENGTH],
    pub(crate) offer_code: Option<Zeroizing<String>>,
    private_scalar: Zeroizing<[u8; 32]>,
    pub public_share: [u8; 32],
}

impl std::fmt::Debug for CPaceClientHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CPaceClientHandshake").field("purpose", &self.purpose).finish_non_exhaustive()
    }
}

/// Parsed `/autopair_hello` request (no password required to parse).
#[derive(Debug, Clone)]
pub struct CPaceHelloMessage {
    pub purpose: String,
    pub sid: [u8; SID_LENGTH],
    pub client_public_share: [u8; 32],
    pub totp_code: Option<String>,
    pub device_id: Option<String>,
}

/// Shared symmetric session key usable by either side to encrypt/decrypt pairing messages.
#[derive(Clone)]
pub struct CPaceSessionKey {
    pub purpose: String,
    pub sid: [u8; SID_LENGTH],
    session_key: Zeroizing<[u8; SESSION_KEY_LENGTH]>,
    pub device_id: Option<String>,
}

impl std::fmt::Debug for CPaceSessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CPaceSessionKey")
            .field("purpose", &self.purpose)
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

pub fn is_cpace_hello(value: &str) -> bool {
    value.trim().starts_with(CPACE_HELLO_PREFIX)
}

pub fn is_cpace_hello_answer(value: &str) -> bool {
    value.trim().starts_with(CPACE_HELLO_ANSWER_PREFIX)
}

pub fn is_cpace_message(value: &str) -> bool {
    value.trim().starts_with(CPACE_MESSAGE_PREFIX)
}

fn fill_random<const N: usize>() -> Result<[u8; N], CPaceError> {
    let mut out = [0u8; N];
    SystemRandom::new().fill(&mut out).map_err(|_| CPaceError::Crypto)?;
    Ok(out)
}

fn random_ristretto_scalar() -> Result<Scalar, CPaceError> {
    loop {
        let wide = Zeroizing::new(fill_random::<64>()?);
        let scalar = Scalar::from_bytes_mod_order_wide(&wide);
        if scalar != Scalar::ZERO {
            return Ok(scalar);
        }
    }
}

fn len_prefixed(value: &[u8]) -> Result<Vec<u8>, CPaceError> {
    if value.len() > 0xFFFF {
        return Err(CPaceError::Invalid("value too long for length-prefixing".into()));
    }
    let mut out = Vec::with_capacity(2 + value.len());
    out.extend_from_slice(&(value.len() as u16).to_be_bytes());
    out.extend_from_slice(value);
    Ok(out)
}

fn derive_generator(password: &str, purpose: &str, sid: &[u8; SID_LENGTH]) -> Result<RistrettoPoint, CPaceError> {
    let dsi_field = len_prefixed(DSI)?;
    let pw_field = Zeroizing::new(len_prefixed(password.as_bytes())?);
    let prefix_len = dsi_field.len() + pw_field.len();
    let pad_len = (HASH_BLOCK_SIZE - (prefix_len % HASH_BLOCK_SIZE)) % HASH_BLOCK_SIZE;

    let mut input = Zeroizing::new(Vec::with_capacity(prefix_len + pad_len + 2 + purpose.len() + 2 + SID_LENGTH));
    input.extend_from_slice(&dsi_field);
    input.extend_from_slice(&pw_field);
    let padded_len = input.len() + pad_len;
    input.resize(padded_len, 0u8);
    input.extend_from_slice(&len_prefixed(purpose.as_bytes())?);
    input.extend_from_slice(&len_prefixed(sid)?);

    let wide = Blake2b512::digest(&*input);
    let mut wide_arr = Zeroizing::new([0u8; 64]);
    wide_arr.copy_from_slice(&wide);
    Ok(RistrettoPoint::from_uniform_bytes(&wide_arr))
}

fn derive_session_key(
    sid: &[u8; SID_LENGTH],
    client_public_share: &[u8; 32],
    server_public_share: &[u8; 32],
    shared_point: &[u8; 32],
    purpose: &str,
) -> Result<Zeroizing<[u8; SESSION_KEY_LENGTH]>, CPaceError> {
    let mut transcript = Vec::with_capacity(256);
    transcript.extend_from_slice(&len_prefixed(sid)?);
    transcript.extend_from_slice(&len_prefixed(client_public_share)?);
    transcript.extend_from_slice(&len_prefixed(server_public_share)?);
    transcript.extend_from_slice(&len_prefixed(shared_point)?);
    transcript.extend_from_slice(&len_prefixed(purpose.as_bytes())?);
    transcript.extend_from_slice(&len_prefixed(DSI)?);

    let digest = Blake2b::<U32>::digest(&transcript);
    let mut key = Zeroizing::new([0u8; SESSION_KEY_LENGTH]);
    key.copy_from_slice(&digest);
    Ok(key)
}

fn message_aad(session: &CPaceSessionKey) -> Result<Vec<u8>, CPaceError> {
    let mut aad = Vec::with_capacity(64);
    aad.extend_from_slice(&len_prefixed(&session.sid)?);
    aad.extend_from_slice(&len_prefixed(session.purpose.as_bytes())?);
    aad.extend_from_slice(&len_prefixed(DSI)?);
    Ok(aad)
}

fn reject_identity_and_decompress(bytes: &[u8; 32]) -> Result<RistrettoPoint, CPaceError> {
    if bool::from(bytes.ct_eq(&[0u8; 32])) {
        return Err(CPaceError::Invalid("invalid CPace share (identity element)".into()));
    }
    CompressedRistretto(*bytes).decompress().ok_or_else(|| CPaceError::Invalid("invalid ristretto255 point".into()))
}

fn b64e(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn b64d(value: &str) -> Result<Vec<u8>, CPaceError> {
    let compact: String = value.chars().filter(|c| !matches!(c, '\r' | '\n' | ' ' | '\t')).collect();
    let trimmed = compact.trim_end_matches('=');
    URL_SAFE_NO_PAD.decode(trimmed).map_err(|_| CPaceError::Invalid("invalid base64url".into()))
}

fn decode_envelope(envelope: &str, prefix: &str) -> Result<Map<String, Value>, CPaceError> {
    let text = envelope.trim();
    let encoded = text.strip_prefix(prefix).ok_or_else(|| CPaceError::Invalid("invalid CPace envelope prefix".into()))?;
    let raw = b64d(encoded)?;
    let val: Value = serde_json::from_slice(&raw).map_err(|_| CPaceError::Invalid("invalid CPace JSON".into()))?;
    val.as_object().cloned().ok_or_else(|| CPaceError::Invalid("CPace payload must be a JSON object".into()))
}

/// Client: build `cpace1-hello:...` and handshake state.
pub fn build_cpace_hello(
    password: &str,
    purpose: &str,
    totp_code: Option<&str>,
    device_id: Option<&str>,
) -> Result<(String, CPaceClientHandshake), CPaceError> {
    let sid = fill_random::<SID_LENGTH>()?;
    let generator = derive_generator(password, purpose, &sid)?;
    let scalar = random_ristretto_scalar()?;
    let public_share = (scalar * generator).compress().to_bytes();

    let mut payload = Map::new();
    payload.insert("v".into(), json!(1));
    payload.insert("purpose".into(), json!(purpose));
    payload.insert("sid".into(), json!(b64e(&sid)));
    payload.insert("ya".into(), json!(b64e(&public_share)));
    if let Some(dev) = device_id.map(str::trim).filter(|s| !s.is_empty()) {
        payload.insert("device".into(), json!(dev));
    }
    let json_bytes = serde_json::to_vec(&Value::Object(payload)).map_err(|_| CPaceError::Crypto)?;
    let env = format!("{CPACE_HELLO_PREFIX}{}", b64e(&json_bytes));
    let hs = CPaceClientHandshake {
        purpose: purpose.to_string(),
        sid,
        offer_code: totp_code.map(str::trim).filter(|c| !c.is_empty()).map(|c| Zeroizing::new(c.to_string())),
        private_scalar: Zeroizing::new(scalar.to_bytes()),
        public_share,
    };
    Ok((env, hs))
}

/// Server: parse `cpace1-hello:...` without needing any password.
pub fn parse_cpace_hello(envelope: &str) -> Result<CPaceHelloMessage, CPaceError> {
    let payload = decode_envelope(envelope, CPACE_HELLO_PREFIX)?;
    if payload.get("v").and_then(Value::as_i64) != Some(1) {
        return Err(CPaceError::Invalid("unsupported CPace hello version".into()));
    }
    let purpose = payload.get("purpose").and_then(Value::as_str).unwrap_or("autopair").to_string();
    let sid_vec = b64d(payload.get("sid").and_then(Value::as_str).unwrap_or_default())?;
    let ya_vec = b64d(payload.get("ya").and_then(Value::as_str).unwrap_or_default())?;
    if sid_vec.len() != SID_LENGTH || ya_vec.len() != 32 {
        return Err(CPaceError::Invalid("invalid CPace hello lengths".into()));
    }
    let mut sid = [0u8; SID_LENGTH];
    sid.copy_from_slice(&sid_vec);
    let mut client_public_share = [0u8; 32];
    client_public_share.copy_from_slice(&ya_vec);
    let totp_code = payload.get("totp").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let device_id = payload.get("device").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    if let Some(ref dev) = device_id
        && (dev.len() > 80 || !dev.is_ascii())
    {
        return Err(CPaceError::Invalid("invalid device id".into()));
    }
    Ok(CPaceHelloMessage { purpose, sid, client_public_share, totp_code, device_id })
}

/// Server: produce `cpace1-hello-answer:...` and shared session key.
pub fn build_cpace_hello_answer(hello: &CPaceHelloMessage, password: &str) -> Result<(String, CPaceSessionKey), CPaceError> {
    let generator = derive_generator(password, &hello.purpose, &hello.sid)?;
    let client_point = reject_identity_and_decompress(&hello.client_public_share)?;
    let scalar = random_ristretto_scalar()?;
    let server_public_share = (scalar * generator).compress().to_bytes();
    let shared_point = (scalar * client_point).compress().to_bytes();
    let session_key =
        derive_session_key(&hello.sid, &hello.client_public_share, &server_public_share, &shared_point, &hello.purpose)?;

    let payload = json!({
        "v": 1,
        "purpose": hello.purpose,
        "yb": b64e(&server_public_share),
    });
    let json_bytes = serde_json::to_vec(&payload).map_err(|_| CPaceError::Crypto)?;
    let session =
        CPaceSessionKey { purpose: hello.purpose.clone(), sid: hello.sid, session_key, device_id: hello.device_id.clone() };
    Ok((format!("{CPACE_HELLO_ANSWER_PREFIX}{}", b64e(&json_bytes)), session))
}

/// Server: complete handshake and embed one encrypted payload in the hello-answer.
pub fn build_cpace_hello_answer_with_payload(
    hello: &CPaceHelloMessage,
    password: &str,
    embedded_plaintext: &str,
) -> Result<String, CPaceError> {
    let (answer_env, session) = build_cpace_hello_answer(hello, password)?;
    let mut payload = decode_envelope(&answer_env, CPACE_HELLO_ANSWER_PREFIX)?;
    payload.insert("payload".into(), json!(encrypt_cpace_message(embedded_plaintext, &session)?));
    let json_bytes = serde_json::to_vec(&Value::Object(payload)).map_err(|_| CPaceError::Crypto)?;
    Ok(format!("{CPACE_HELLO_ANSWER_PREFIX}{}", b64e(&json_bytes)))
}

/// Client: complete handshake from `cpace1-hello-answer:...`.
pub fn complete_cpace_handshake(envelope: &str, handshake: &CPaceClientHandshake) -> Result<CPaceSessionKey, CPaceError> {
    let payload = decode_envelope(envelope, CPACE_HELLO_ANSWER_PREFIX)?;
    if payload.get("v").and_then(Value::as_i64) != Some(1) {
        return Err(CPaceError::Invalid("unsupported CPace hello-answer version".into()));
    }
    let purpose = payload.get("purpose").and_then(Value::as_str).unwrap_or("autopair");
    if purpose != handshake.purpose {
        return Err(CPaceError::Invalid("CPace purpose mismatch".into()));
    }
    let yb_vec = b64d(payload.get("yb").and_then(Value::as_str).unwrap_or_default())?;
    if yb_vec.len() != 32 {
        return Err(CPaceError::Invalid("invalid CPace hello-answer length".into()));
    }
    let mut server_public_share = [0u8; 32];
    server_public_share.copy_from_slice(&yb_vec);
    let server_point = reject_identity_and_decompress(&server_public_share)?;
    let scalar = Scalar::from_canonical_bytes(*handshake.private_scalar).into_option().ok_or(CPaceError::Crypto)?;
    let shared_point = (scalar * server_point).compress().to_bytes();
    let session_key = derive_session_key(&handshake.sid, &handshake.public_share, &server_public_share, &shared_point, purpose)?;
    Ok(CPaceSessionKey { purpose: purpose.to_string(), sid: handshake.sid, session_key, device_id: None })
}

/// Client: complete handshake and decrypt the embedded payload in one step.
pub fn parse_cpace_hello_answer_payload(envelope: &str, handshake: &CPaceClientHandshake) -> Result<String, CPaceError> {
    let payload = decode_envelope(envelope, CPACE_HELLO_ANSWER_PREFIX)?;
    let embedded = payload
        .get("payload")
        .and_then(Value::as_str)
        .ok_or_else(|| CPaceError::Invalid("CPace hello-answer has no embedded payload".into()))?;
    let session = complete_cpace_handshake(envelope, handshake)?;
    decrypt_cpace_message(embedded, &session)
}

/// Either side: encrypt a pairing message under the established CPace session key.
pub fn encrypt_cpace_message(plaintext: &str, session: &CPaceSessionKey) -> Result<String, CPaceError> {
    let nonce = fill_random::<NONCE_LENGTH>()?;
    let aad = message_aad(session)?;
    let cipher = XChaCha20Poly1305::new((&*session.session_key).into());
    let ciphertext =
        cipher.encrypt(&XNonce::from(nonce), Payload { msg: plaintext.as_bytes(), aad: &aad }).map_err(|_| CPaceError::Crypto)?;
    let payload = json!({
        "v": 1,
        "purpose": session.purpose,
        "nonce": b64e(&nonce),
        "ciphertext": b64e(&ciphertext),
    });
    let json_bytes = serde_json::to_vec(&payload).map_err(|_| CPaceError::Crypto)?;
    Ok(format!("{CPACE_MESSAGE_PREFIX}{}", b64e(&json_bytes)))
}

/// Either side: decrypt a `cpace1:...` pairing message.
pub fn decrypt_cpace_message(envelope: &str, session: &CPaceSessionKey) -> Result<String, CPaceError> {
    let payload = decode_envelope(envelope, CPACE_MESSAGE_PREFIX)?;
    if payload.get("v").and_then(Value::as_i64) != Some(1) {
        return Err(CPaceError::Invalid("unsupported CPace message version".into()));
    }
    let purpose = payload.get("purpose").and_then(Value::as_str).unwrap_or("autopair");
    if purpose != session.purpose {
        return Err(CPaceError::Invalid("CPace message purpose mismatch".into()));
    }
    let nonce = b64d(payload.get("nonce").and_then(Value::as_str).unwrap_or_default())?;
    let ciphertext = b64d(payload.get("ciphertext").and_then(Value::as_str).unwrap_or_default())?;
    let nonce_arr: [u8; NONCE_LENGTH] = nonce.try_into().map_err(|_| CPaceError::Invalid("invalid CPace nonce length".into()))?;
    let aad = message_aad(session)?;
    let cipher = XChaCha20Poly1305::new((&*session.session_key).into());
    let plain =
        cipher.decrypt(&XNonce::from(nonce_arr), Payload { msg: &ciphertext, aad: &aad }).map_err(|_| CPaceError::Crypto)?;
    String::from_utf8(plain).map_err(|_| CPaceError::Invalid("CPace plaintext was not UTF-8".into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpace_round_trip_and_wrong_password_rejection() {
        let (hello_env, hs) = build_cpace_hello("synthetic-passphrase-2026", "autopair", Some("123456"), Some("dev-1")).unwrap();
        assert!(is_cpace_hello(&hello_env));
        let parsed = parse_cpace_hello(&hello_env).unwrap();
        assert!(parsed.totp_code.is_none());
        assert_eq!(hs.offer_code.as_ref().unwrap().as_str(), "123456");
        assert_eq!(parsed.device_id.as_deref(), Some("dev-1"));

        let (ans_env, srv_sess) = build_cpace_hello_answer(&parsed, "synthetic-passphrase-2026").unwrap();
        assert!(is_cpace_hello_answer(&ans_env));
        let cli_sess = complete_cpace_handshake(&ans_env, &hs).unwrap();

        let enc = encrypt_cpace_message("hello-offer-sdp", &cli_sess).unwrap();
        assert!(is_cpace_message(&enc));
        assert_eq!(decrypt_cpace_message(&enc, &srv_sess).unwrap(), "hello-offer-sdp");

        let reply = encrypt_cpace_message("hello-answer-sdp", &srv_sess).unwrap();
        assert_eq!(decrypt_cpace_message(&reply, &cli_sess).unwrap(), "hello-answer-sdp");

        // Wrong password derives a different session key so AEAD fails.
        let (wrong_ans, wrong_srv) = build_cpace_hello_answer(&parsed, "wrong-password").unwrap();
        let wrong_cli = complete_cpace_handshake(&wrong_ans, &hs).unwrap();
        let enc_wrong = encrypt_cpace_message("offer", &wrong_cli).unwrap();
        assert!(decrypt_cpace_message(&enc_wrong, &wrong_srv).is_err());

        // Embedded payload helper
        let embedded = build_cpace_hello_answer_with_payload(&parsed, "synthetic-passphrase-2026", "secret-otp").unwrap();
        assert_eq!(parse_cpace_hello_answer_payload(&embedded, &hs).unwrap(), "secret-otp");
    }

    #[test]
    fn cpace_rejects_identity_element() {
        let fake_hello = CPaceHelloMessage {
            purpose: "autopair".into(),
            sid: [1u8; 16],
            client_public_share: [0u8; 32],
            totp_code: None,
            device_id: None,
        };
        assert!(build_cpace_hello_answer(&fake_hello, "pw").is_err());
    }

    #[test]
    fn cpace_matches_python_pysodium_golden_vector() {
        fn decode_hex_32(hex: &str) -> [u8; 32] {
            let mut out = [0u8; 32];
            for (i, slot) in out.iter_mut().enumerate() {
                *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
            }
            out
        }

        let sid: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let generator = derive_generator("synthetic-pw-2026", "autopair", &sid).unwrap();
        assert_eq!(
            generator.compress().to_bytes(),
            decode_hex_32("c8fc2069fbacbea48b7da4bfcb3267a2f567f0017884c5b79528d5abc3204c46"),
            "Ristretto255 generator must match AutoYou Server (pysodium)"
        );

        let mut ra_bytes = [0u8; 32];
        ra_bytes[0] = 3;
        let mut rb_bytes = [0u8; 32];
        rb_bytes[0] = 5;
        let ra = Scalar::from_bytes_mod_order(ra_bytes);
        let rb = Scalar::from_bytes_mod_order(rb_bytes);

        let ya = (ra * generator).compress().to_bytes();
        let yb = (rb * generator).compress().to_bytes();
        assert_eq!(ya, decode_hex_32("64cc686d376274acc2e3d927cbcd56dc26646ce1561b7647b39f432c5b7d4f25"));
        assert_eq!(yb, decode_hex_32("781e38adabe2e8d021ef92f817da9ab76fbe170e6e2bd10bf05087b3c65ffe26"));

        let shared = (ra * reject_identity_and_decompress(&yb).unwrap()).compress().to_bytes();
        let sk = derive_session_key(&sid, &ya, &yb, &shared, "autopair").unwrap();
        assert_eq!(*sk, decode_hex_32("413b7786d41d70fc56b5daa5dbcb0887b6fe009c513fdfa8f804048170fc5db6"));

        // Decrypt a live XChaCha20-Poly1305 ciphertext produced by Python's pairing_cpace.py
        let sess = CPaceSessionKey { purpose: "autopair".into(), sid, session_key: sk, device_id: None };
        let py_cipher = "cpace1:eyJ2IjoxLCJwdXJwb3NlIjoiYXV0b3BhaXIiLCJub25jZSI6ImlmNTNIcFFybFAwbWFERTVfS1V1V01LVVNFc1MxZHJLIiwiY2lwaGVydGV4dCI6IkZrWUowYlFrVzZFXzNiSjdWUGpoSUxlMF9Yd19DVmdteXotM1ZhczNSeU9OR0xYQWhDWVYifQ";
        assert_eq!(decrypt_cpace_message(py_cipher, &sess).unwrap(), "hello-from-python-cpace");
    }
}
