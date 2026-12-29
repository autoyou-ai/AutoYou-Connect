// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Full `AutoYou-Server` WebRTC SCTP client, `DataChannelManager` chunk/ACK
//! protocol, `/_autoyou/chat-files/v1` bidirectional file transfer, and
//! HTTP-via-SCTP secure remote web proxy.
//!
//! Connects directly to a full `AutoYou-Server` instance using its `/otp`
//! pairing credential (plaintext Normal mode or PBKDF2 + Fernet encrypted
//! Secure / Secure Professional mode) or server URL + OTP/TOTP, negotiates
//! `/auth` and `/signal/{session_id}`, opens the `"chat"` SCTP DataChannel,
//! and bridges chat, voice/video call signaling, bidirectional files, and
//! local loopback HTTP/SSE/media web proxying.

mod bounds;
mod cookies;
use crate::engine::{ApiError, CANNOT_SAVE, NO_SECURE_KEY, NOT_CONNECTED};
use crate::files::{
    MAX_TRANSFER_BYTES, MISSING_TRANSFER, OVER_SIZE_LIMIT, TransferItem, TransferStore, UNREADABLE_FILE, hex_encode,
    infer_mime_and_kind, new_transfer_id, sanitize_filename, sha256_file,
};
use aes::Aes128;
use aes::cipher::{BlockDecrypt, KeyInit, generic_array::GenericArray};
use autoyou_connect::wire::{auth::b64, call::CallEvent, now_ms};
use autoyou_connect_webrtc::{DataChannelSpec, DtlsNegotiated, IceServerSpec, RtcChannel, RtcMessage, RtcPeer, RtcPeerConfig};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD},
};
pub(crate) use bounds::decode_body;
use bounds::{read_chunk, valid_hex};
use bytes::Bytes;
use flate2::{
    Compression,
    read::{GzDecoder, ZlibDecoder},
    write::GzEncoder,
};
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::{Frame as HttpFrame, Incoming};
use hyper_util::rt::TokioIo;
use ring::{hmac, pbkdf2};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::io::{Read, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, mpsc, oneshot};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

/// Small voice notes and generated media arrive inline without a file reference.
/// Use a local transfer id and the same private file store as other downloads.
async fn store_inline_attachment(
    transfers: &TransferStore,
    conversation: &str,
    att: &Value,
    sender: &str,
) -> Result<Value, ApiError> {
    let encoded = att["data"].as_str().unwrap_or_default();
    let encoded =
        if encoded.starts_with("data:") { encoded.split_once(',').map(|(_, data)| data).unwrap_or_default() } else { encoded };
    if encoded.is_empty() || encoded.len() > 48 * 1024 * 1024 {
        return Err(ApiError::invalid("That attachment is empty or too large."));
    }
    let bytes = STANDARD.decode(encoded).map_err(|_| ApiError::invalid("That attachment arrived damaged."))?;
    let size = bytes.len() as u64;
    if att["size_bytes"].as_u64().is_some_and(|expected| expected > 0 && expected != size) {
        return Err(ApiError::invalid("Only part of that attachment arrived."));
    }
    let filename = sanitize_filename(att["filename"].as_str().unwrap_or("attachment"));
    let (mime, media_kind) = infer_mime_and_kind(&filename, att["mimetype"].as_str(), att["meta"]["kind"].as_str());
    let _reservation = transfers.reserve_download(size)?;
    let path = transfers.stage_bytes(&filename, &bytes).await?;
    Ok(transfers.upsert(TransferItem {
        id: new_transfer_id(),
        conversation: conversation.into(),
        direction: "download".into(),
        filename,
        mime,
        media_kind,
        size,
        transferred: size,
        speed_bps: 0,
        status: "completed".into(),
        sha256: hex_encode(&Sha256::digest(&bytes)),
        verified: false,
        from_id: conversation.into(),
        from_name: sender.into(),
        mine: false,
        caption: att["caption"].as_str().unwrap_or_default().into(),
        duration_ms: att["meta"]["duration_ms"].as_u64(),
        error: None,
        at_ms: now_ms(),
        local_path: Some(path),
    }))
}

const CHAT_CHANNEL_LABEL: &str = "chat";
const SESSION_RECEIVE_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_MAX_SCTP_JSON_BYTES: usize = 1024;
const ACK_WINDOW_SIZE: usize = 64;
const ACK_TIMEOUT: Duration = Duration::from_secs(7);
const ACK_MAX_RETRIES: usize = 4;
const MAX_REASSEMBLY_BYTES: usize = 128 * 1024 * 1024;
const MAX_REASSEMBLY_POOL_BYTES: usize = 256 * 1024 * 1024;
const CHUNK_STALE_SECS: u64 = 60;
const CHAT_FILES_PREFIX: &str = "/_autoyou/chat-files/v1";
const CHAT_FILE_CHUNK_BYTES: usize = 256 * 1024;
const AYB1_MAGIC: &[u8; 4] = b"AYB1";
const AYB1_RESPONSE_BODY: u8 = 1;
const BINARY_HTTP_WINDOW_FRAMES: u32 = 32;
const WS_ACCEPT_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

pub fn finish_rpc_timeout_secs(size: u64) -> u64 {
    (120 + size.div_ceil(16 * 1024 * 1024)).clamp(180, 900)
}

const ENTER_CODE: &str = "Enter the pairing code from your AutoYou server, or the 6-digit code from the authenticator app.";
const BAD_ADDRESS: &str = "That server address doesn't look right. Check it, then try again.";
const SERVER_TROUBLE: &str = "Something went wrong while contacting the server. Try again.";
const SERVER_LOST: &str = "The connection to the server was lost. Try again.";
const SERVER_SILENT: &str = "The server didn't answer in time. Try again.";
const UNREADABLE_ANSWER: &str = "The answer from the other device couldn't be read. Try again.";
const COULD_NOT_FINISH: &str = "The server couldn't finish connecting. Try again.";
const CANNOT_OPEN_PAGES: &str = "Couldn't open this in your browser. Restart AutoYou Connect, then try again.";
// Shown by the browser as the whole page.
const PAGE_LOST: &str =
    "The other device is no longer connected. Connect to it again in AutoYou Connect, then open it from there.";
const PAGE_SLOW: &str = "The other device took too long to answer. Reload this page to try again.";
const PAGE_STOPPED: &str = "This page couldn't be loaded from the other device. Reload it to try again.";
const FILE_NOT_CONFIRMED: &str = "The other device didn't confirm that it got the whole file. Send it again.";
const SEND_FAILED: &str = "That couldn't be sent. Reconnect, then try again.";

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedServer {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default)]
    pub pairing_mode: String,
    pub paired_at_ms: u64,
    #[serde(default)]
    pub last_seen_ms: u64,
}

#[derive(Debug, Clone)]
pub struct ParsedServerInput {
    pub url: Option<String>,
    pub otp: Option<String>,
    pub encrypted: bool,
}

/// Inspect a pasted text to determine if it is a full `AutoYou-Server` invite
/// (`/otp {...}`, `/otp <fernet>`, `{"otp":...,"url":...}`, or `https://...`).
pub fn inspect_server_input(raw: &str) -> Option<ParsedServerInput> {
    let trimmed = raw.trim();
    let ay = if trimmed.starts_with("ay://") { Some(autoyou_connect::wire::ay::parse(trimmed, "p").ok()?) } else { None };
    let trimmed = ay.as_ref().map_or(trimmed, |t| t.payload.as_str());
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("autoyou-connect://")
        || lower.starts_with("autoyou://")
        || lower.starts_with("ayc1.")
        || lower.starts_with("/peerpair")
        || autoyou_connect_pairing::peer_link::inspect_peer_link_input(trimmed).is_some()
    {
        return None;
    }
    if let Some(after) = trimmed.strip_prefix("/otp") {
        let content = after.trim().replace("\\n", "\n");
        let content = content.trim();
        if content.is_empty() {
            return None;
        }
        if let Ok(val) = serde_json::from_str::<Value>(content) {
            return parse_otp_json(&val);
        }
        return Some(ParsedServerInput { url: None, otp: None, encrypted: true });
    }
    if trimmed.starts_with('{') {
        if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
            if val.get("endpoint_id").is_some() && val.get("redemption").is_some() {
                return None; // AutoYou-Server Iroh PairingAnswer
            }
            if val.get("otp").is_some() || val.get("url").is_some() {
                return parse_otp_json(&val);
            }
        }
        return None;
    }
    if lower.starts_with("http://") || lower.starts_with("https://") {
        return Some(ParsedServerInput { url: Some(trimmed.trim_end_matches('/').to_string()), otp: None, encrypted: false });
    }
    None
}

fn parse_otp_json(val: &Value) -> Option<ParsedServerInput> {
    let url = val
        .get("url")
        .and_then(Value::as_str)
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| s.starts_with("http://") || s.starts_with("https://"));
    let otp = val.get("otp").and_then(Value::as_str).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if url.is_none() && otp.is_none() {
        return None;
    }
    Some(ParsedServerInput { url, otp, encrypted: false })
}

/// A damaged or incomplete server invite. The cause is a fixed phrase, never the invite itself.
fn unreadable_invite(code: &'static str, cause: &'static str) -> ApiError {
    tracing::debug!(cause, "server invite not readable");
    ApiError::new(code, "That server invite couldn't be read. Copy all of it and paste it again, or get a new one.")
}

/// Decrypt an `AutoYou-Server` Secure / Secure Professional `/otp` Fernet envelope:
/// `base64url(salt[16] || fernet_raw_bytes)` keyed with PBKDF2-HMAC-SHA256 (600,000 rounds).
pub fn fernet_decrypt_otp(envelope: &str, password: &str) -> Result<String, ApiError> {
    let clean: String = envelope.chars().filter(|c| !c.is_whitespace()).collect();
    let clean = clean.trim_end_matches('=');
    let raw = URL_SAFE_NO_PAD
        .decode(clean)
        .or_else(|_| URL_SAFE.decode(format!("{clean}{}", "=".repeat((4 - clean.len() % 4) % 4))))
        .map_err(|_| unreadable_invite("invalid", "invalid encrypted /otp envelope"))?;
    // salt(16) + version(1) + timestamp(8) + iv(16) + block(>=16) + hmac(32) = min 89 bytes
    if raw.len() < 89 {
        return Err(unreadable_invite("invalid", "encrypted /otp envelope is truncated"));
    }
    let (salt, token) = (&raw[..16], &raw[16..]);
    if token[0] != 0x80 {
        return Err(unreadable_invite("invalid", "unsupported encrypted /otp version"));
    }
    let body_end = token.len() - 32;
    let signed_part = &token[..body_end];
    let tag = &token[body_end..];
    let iv = &token[9..25];
    let ciphertext = &token[25..body_end];
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 {
        return Err(unreadable_invite("invalid", "invalid encrypted /otp block length"));
    }

    let derived = derive_pbkdf2(password.as_bytes(), salt);
    let signing_key = hmac::Key::new(hmac::HMAC_SHA256, &derived[..16]);
    hmac::verify(&signing_key, signed_part, tag)
        .map_err(|_| ApiError::new("denied", "That password doesn't match this server invite. Check it, then try again."))?;

    let cipher = Aes128::new_from_slice(&derived[16..32]).map_err(|_| unreadable_invite("invalid", "cipher key"))?;
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    let mut prev = [0u8; 16];
    prev.copy_from_slice(iv);
    for chunk in plain.chunks_mut(16) {
        let mut current = [0u8; 16];
        current.copy_from_slice(chunk);
        let block = GenericArray::from_mut_slice(chunk);
        cipher.decrypt_block(block);
        for (b, p) in chunk.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        prev = current;
    }
    // Strip PKCS#7 padding in constant-ish style
    let pad = *plain.last().unwrap_or(&0) as usize;
    if pad == 0 || pad > 16 || pad > plain.len() || !plain[plain.len() - pad..].iter().all(|&b| b as usize == pad) {
        return Err(unreadable_invite("denied", "decrypted /otp padding check failed"));
    }
    let out_len = plain.len() - pad;
    let utf8 = std::str::from_utf8(&plain[..out_len])
        .map_err(|_| unreadable_invite("invalid", "decrypted /otp was not valid UTF-8"))?
        .to_string();
    Ok(utf8)
}

fn derive_pbkdf2(password: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, NonZeroU32::new(600_000).unwrap(), salt, password, key.as_mut());
    key
}

fn invite_without_address() -> ApiError {
    ApiError::invalid("This invite doesn't say where the server is. Paste the server's address instead, or get a new invite.")
}

/// Resolve `(server_url, otp)` from raw input + optional password + optional code/OTP.
pub fn resolve_server_credentials(raw: &str, password: &str, code_or_otp: &str) -> Result<(String, String), ApiError> {
    let trimmed = raw.trim();
    let ay = if trimmed.starts_with("ay://") {
        Some(
            autoyou_connect::wire::ay::parse(trimmed, "p")
                .map_err(|_| unreadable_invite("invalid", "invalid or expired invitation"))?,
        )
    } else {
        None
    };
    let trimmed = ay.as_ref().map_or(trimmed, |t| t.payload.as_str());
    let body = trimmed.strip_prefix("/otp").map(|s| s.trim().replace("\\n", "\n")).unwrap_or_else(|| trimmed.to_string());
    let body = body.trim();

    if body.starts_with('{') {
        let val: Value = serde_json::from_str(body).map_err(|_| unreadable_invite("invalid", "invalid /otp JSON"))?;
        let parsed = parse_otp_json(&val).ok_or_else(|| unreadable_invite("invalid", "missing url or otp in /otp JSON"))?;
        let url = parsed.url.ok_or_else(invite_without_address)?;
        let otp = parsed
            .otp
            .or_else(|| (!code_or_otp.trim().is_empty()).then(|| code_or_otp.trim().to_string()))
            .ok_or_else(|| ApiError::new("code_required", ENTER_CODE))?;
        return Ok((url, otp));
    }

    if body.to_ascii_lowercase().starts_with("http://") || body.to_ascii_lowercase().starts_with("https://") {
        let url = body.trim_end_matches('/').to_string();
        let otp = code_or_otp.trim();
        if otp.is_empty() {
            return Err(ApiError::new("code_required", ENTER_CODE));
        }
        return Ok((url, otp.to_string()));
    }

    // Encrypted Fernet /otp envelope
    if password.is_empty() {
        return Err(ApiError::new("password_required", "This server invite is locked. Enter the server password to open it."));
    }
    let decrypted = Zeroizing::new(fernet_decrypt_otp(body, password)?);
    let val: Value =
        serde_json::from_str(&decrypted).map_err(|_| unreadable_invite("invalid", "decrypted /otp payload was not JSON"))?;
    let parsed = parse_otp_json(&val).ok_or_else(|| unreadable_invite("invalid", "decrypted /otp payload lacked url/otp"))?;
    let url = parsed.url.ok_or_else(invite_without_address)?;
    let otp =
        parsed.otp.or_else(|| (!code_or_otp.trim().is_empty()).then(|| code_or_otp.trim().to_string())).ok_or_else(|| {
            ApiError::new("code_required", "This server also needs the 6-digit code from the authenticator app. Enter that code.")
        })?;
    Ok((url, otp))
}

/// The signaling address need not be an ICE candidate. A server on this
/// computer may only advertise its interface addresses. Use normal host
/// gathering (including loopback), without contacting STUN or TURN for it.
fn server_rtc_config(host: &str, mut ice_servers: Vec<IceServerSpec>) -> RtcPeerConfig {
    let local = host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok_and(|addr| addr.is_loopback());
    if local {
        ice_servers.clear();
    }
    RtcPeerConfig { ice_servers, local_ice: !local, ..RtcPeerConfig::default() }
}

fn parse_http_url(raw: &str) -> Result<autoyou_connect_pairing::http_client::ParsedUrl, ApiError> {
    let parsed = autoyou_connect_pairing::http_client::parse_url(raw).map_err(|_| ApiError::invalid(BAD_ADDRESS))?;
    if !parsed.https && !autoyou_connect_pairing::http_client::is_loopback_host(&parsed.host) {
        return Err(ApiError::invalid("Use the server's HTTPS address to sign in from another computer."));
    }
    Ok(parsed)
}

#[test]
fn server_sign_in_requires_https_off_device() {
    assert!(parse_http_url("http://127.0.0.1:8001").is_ok());
    assert!(parse_http_url("http://[::1]:8001").is_ok());
    assert!(parse_http_url("http://192.168.1.2").is_err());
    assert!(parse_http_url("http://example.org").is_err());
    assert!(parse_http_url("https://example.org").is_ok());
    assert!(parse_http_url("https://someone@example.org").is_err());
}

async fn http_json(method: Method, url: &str, body: Option<&Value>) -> Result<(StatusCode, Value), ApiError> {
    let parsed = parse_http_url(url)?;
    let addr = if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let tcp = tokio::time::timeout(Duration::from_secs(12), TcpStream::connect(&addr))
        .await
        .map_err(|_| {
            let message = format!("The server at {addr} didn't answer. Check that it's turned on and online, then try again.");
            ApiError::new("unreachable", message)
        })?
        .map_err(|e| {
            let message = format!("Couldn't connect to {addr}. Check the address and that the server is on, then try again.");
            ApiError::logged("unreachable", message, e)
        })?;
    if !parsed.https && !tcp.peer_addr().is_ok_and(|address| address.ip().is_loopback()) {
        return Err(ApiError::invalid("Use HTTPS to connect to another computer."));
    }
    let _ = tcp.set_nodelay(true);

    let payload_bytes = match body {
        Some(v) => serde_json::to_vec(v).map_err(|e| ApiError::logged("invalid", SERVER_TROUBLE, e))?,
        None => Vec::new(),
    };
    let host_hdr = if (parsed.https && parsed.port == 443) || (!parsed.https && parsed.port == 80) {
        parsed.host.clone()
    } else if parsed.host.contains(':') {
        format!("[{}]:{}", parsed.host, parsed.port)
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let mut req_builder = Request::builder()
        .method(method)
        .uri(&parsed.path_and_query)
        .header(header::HOST, host_hdr)
        .header(header::ACCEPT, "application/json")
        .header(header::CONNECTION, "close");
    if body.is_some() {
        req_builder =
            req_builder.header(header::CONTENT_TYPE, "application/json").header(header::CONTENT_LENGTH, payload_bytes.len());
    }
    // Only an address with characters that a web address can't have fails here.
    let req = req_builder.body(Full::new(Bytes::from(payload_bytes))).map_err(|e| ApiError::logged("invalid", BAD_ADDRESS, e))?;

    let (status, bytes) = if parsed.https {
        let tls_cfg = autoyou_connect_pairing::http_client::build_tls_config(&parsed.host)
            .map_err(|e| ApiError::logged("network", SERVER_TROUBLE, e))?;
        let sni = ServerName::try_from(parsed.host.clone()).map_err(|_| ApiError::invalid(BAD_ADDRESS))?;
        let tls = tokio::time::timeout(Duration::from_secs(12), TlsConnector::from(tls_cfg).connect(sni, tcp))
            .await
            .map_err(|_| ApiError::logged("unreachable", SERVER_SILENT, "TLS handshake timed out"))?
            .map_err(|e| {
                let message = format!(
                    "Couldn't make a secure connection to {}. Check the address, or ask the server's owner for help.",
                    parsed.host
                );
                ApiError::logged("network", message, e)
            })?;
        send_http1(tls, req).await?
    } else {
        send_http1(tcp, req).await?
    };

    let json_val = serde_json::from_slice::<Value>(&bytes).unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&bytes)}));
    Ok((status, json_val))
}

async fn send_http1<S>(io: S, req: Request<Full<Bytes>>) -> Result<(StatusCode, Bytes), ApiError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(io)).await.map_err(|e| ApiError::logged("network", SERVER_LOST, e))?;
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let resp = tokio::time::timeout(Duration::from_secs(20), sender.send_request(req))
        .await
        .map_err(|_| ApiError::new("timeout", SERVER_SILENT))?
        .map_err(|e| ApiError::logged("network", SERVER_LOST, e))?;
    let status = resp.status();
    let bytes = http_body_util::Limited::new(resp.into_body(), 4 * 1024 * 1024)
        .collect()
        .await
        .map_err(|e| ApiError::logged("network", "The server's answer couldn't be read. Try again.", e))?
        .to_bytes();
    Ok((status, bytes))
}

// ---------- Chunking & Reassembly (`shared/datachannel_manager.py` compatible) ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChunkInfo {
    chunk_id: String,
    total_chunks: usize,
    chunk_index: usize,
    chunk_size: usize,
    total_size: usize,
    checksum: String,
}

struct ReassemblyEntry {
    info: ChunkInfo,
    chunks: BTreeMap<usize, Vec<u8>>,
    bytes: usize,
    updated_at: Instant,
}

#[derive(Default)]
struct ChunkReassembler {
    pending: HashMap<String, ReassemblyEntry>,
    pool_bytes: usize,
    completed_ids: Vec<String>,
}

impl ChunkReassembler {
    fn add_chunk(&mut self, chunk_info: ChunkInfo, chunk_data_b64: &str) -> Result<Option<Value>, ()> {
        self.cleanup_stale();
        if chunk_info.total_chunks == 0
            || chunk_info.chunk_index >= chunk_info.total_chunks
            || chunk_info.total_size > MAX_REASSEMBLY_BYTES
            || chunk_info.total_chunks > 200_000
        {
            self.discard(&chunk_info.chunk_id);
            return Err(());
        }
        let Ok(raw) = STANDARD.decode(chunk_data_b64.trim()) else {
            self.discard(&chunk_info.chunk_id);
            return Err(());
        };
        let chunk_id = chunk_info.chunk_id.clone();
        let entry = self.pending.entry(chunk_id.clone()).or_insert_with(|| ReassemblyEntry {
            info: chunk_info.clone(),
            chunks: BTreeMap::new(),
            bytes: 0,
            updated_at: Instant::now(),
        });
        if entry.info.total_size != chunk_info.total_size
            || entry.info.total_chunks != chunk_info.total_chunks
            || entry.info.checksum != chunk_info.checksum
        {
            self.discard(&chunk_id);
            return Err(());
        }
        let prev = entry.chunks.get(&chunk_info.chunk_index).map(Vec::len).unwrap_or(0);
        let delta = raw.len().saturating_sub(prev);
        if entry.bytes + delta > MAX_REASSEMBLY_BYTES || self.pool_bytes + delta > MAX_REASSEMBLY_POOL_BYTES {
            self.discard(&chunk_id);
            return Err(());
        }
        entry.bytes += delta;
        self.pool_bytes += delta;
        entry.updated_at = Instant::now();
        entry.chunks.insert(chunk_info.chunk_index, raw);
        if entry.chunks.len() < entry.info.total_chunks {
            return Ok(None);
        }
        let completed = self.pending.remove(&chunk_id).ok_or(())?;
        self.pool_bytes = self.pool_bytes.saturating_sub(completed.bytes);
        let mut full = Vec::with_capacity(completed.info.total_size);
        for idx in 0..completed.info.total_chunks {
            full.extend_from_slice(completed.chunks.get(&idx).ok_or(())?);
        }
        let digest = hex_encode(&Sha256::digest(&full));
        if full.len() != completed.info.total_size || digest != completed.info.checksum.to_ascii_lowercase() {
            tracing::warn!(%chunk_id, "SCTP chunk checksum mismatch");
            return Err(());
        }
        let parsed: Value = serde_json::from_slice(&full).map_err(|_| ())?;
        if let Some(mid) = parsed.get("header").and_then(|h| h.get("message_id")).and_then(Value::as_str) {
            if self.completed_ids.iter().any(|x| x == mid) {
                return Ok(None);
            }
            if self.completed_ids.len() >= 256 {
                self.completed_ids.remove(0);
            }
            self.completed_ids.push(mid.to_string());
        }
        Ok(Some(parsed))
    }

    fn discard(&mut self, chunk_id: &str) {
        if let Some(removed) = self.pending.remove(chunk_id) {
            self.pool_bytes = self.pool_bytes.saturating_sub(removed.bytes);
        }
    }

    fn cleanup_stale(&mut self) {
        let cutoff = Duration::from_secs(CHUNK_STALE_SECS);
        let stale: Vec<String> =
            self.pending.iter().filter(|(_, e)| e.updated_at.elapsed() > cutoff).map(|(k, _)| k.clone()).collect();
        for id in stale {
            self.discard(&id);
        }
    }
}

/// decode `AYB1` binary HTTP body frames from `shared/binary_http.py`.
pub fn decode_ayb1_frame(frame: &[u8]) -> Option<(u8, String, u32, Bytes)> {
    if frame.len() <= 10 || frame.len() > 16 * 1024 || &frame[..4] != AYB1_MAGIC {
        return None;
    }
    let kind = frame[4];
    let id_len = frame[5] as usize;
    let seq = u32::from_be_bytes([frame[6], frame[7], frame[8], frame[9]]);
    if id_len == 0 || id_len > 128 || seq == 0 || 10 + id_len >= frame.len() {
        return None;
    }
    let req_id = std::str::from_utf8(&frame[10..10 + id_len]).ok()?.to_string();
    if !matches!(kind, 1 | 2) || !req_id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
        return None;
    }
    Some((kind, req_id, seq, Bytes::copy_from_slice(&frame[10 + id_len..])))
}

enum StreamItem {
    Start { status: u16, headers: Vec<(String, String)>, decoded_body: bool },
    Data(Bytes),
    End,
    Error(String),
}

enum WsEvent {
    Open { ok: bool, subprotocol: Option<String> },
    Data { is_binary: bool, bytes: Vec<u8> },
    Close { code: u16, reason: String },
}

/// Local disk-backed `/_autoyou/chat-files/v1` store so `AutoYou-Server` can push files to Connect.
struct InboundChatFile {
    local_id: String,
    reservation: Option<crate::files::Reservation>,
    digest: Option<String>,
    filename: String,
    mime: String,
    size: u64,
    received: u64,
    token: String,
    part_path: PathBuf,
    complete: bool,
    chunks: HashSet<u64>,
    chunk_sizes: BTreeMap<u64, u64>,
    hasher: Sha256,
    hashed_offset: u64,
}

impl InboundChatFile {
    async fn advance_hash(&mut self, just_written_offset: u64, just_written_bytes: &[u8]) -> Result<(), String> {
        self.chunk_sizes.insert(just_written_offset, just_written_bytes.len() as u64);
        let mut reader: Option<tokio::fs::File> = None;
        while self.hashed_offset < self.size {
            let pos = self.hashed_offset;
            let Some(length) = self.chunk_sizes.remove(&pos) else { break };
            if pos == just_written_offset && just_written_bytes.len() as u64 == length {
                self.hasher.update(just_written_bytes);
            } else {
                let file = match reader.as_mut() {
                    Some(f) => f,
                    None => {
                        let f = tokio::fs::File::open(&self.part_path).await.map_err(|e| e.to_string())?;
                        reader.insert(f)
                    }
                };
                file.seek(SeekFrom::Start(pos)).await.map_err(|e| e.to_string())?;
                let mut buf = vec![0u8; length as usize];
                file.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
                self.hasher.update(&buf);
            }
            self.hashed_offset = pos + length;
        }
        Ok(())
    }

    async fn finalize_hash(&mut self) -> Result<String, String> {
        if self.hashed_offset < self.size {
            let mut file = tokio::fs::File::open(&self.part_path).await.map_err(|e| e.to_string())?;
            file.seek(SeekFrom::Start(self.hashed_offset)).await.map_err(|e| e.to_string())?;
            let mut remaining = self.size - self.hashed_offset;
            let mut buf = vec![0u8; CHAT_FILE_CHUNK_BYTES];
            while remaining > 0 {
                let want = (remaining as usize).min(buf.len());
                let n = file.read(&mut buf[..want]).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("incomplete file".into());
                }
                self.hasher.update(&buf[..n]);
                self.hashed_offset += n as u64;
                remaining -= n as u64;
            }
        }
        let hasher = self.hasher.clone();
        Ok(hex_encode(&hasher.finalize()))
    }
}

pub struct ServerSession {
    // Signaling labels aren't authenticated identities. Scope grants expire
    // with this specific authenticated channel, even across reconnects.
    scopes: Mutex<Vec<String>>,
    requests: Mutex<HashMap<String, oneshot::Sender<()>>>,
    pub id: String,
    pub server_name: String,
    pub server_url: String,
    pub session_id: String,
    pub pairing_mode: String,
    channel: RtcChannel,
    peer: Arc<RtcPeer>,
    ack_waiters: Mutex<HashMap<(String, usize), oneshot::Sender<()>>>,
    http_waiters: Mutex<HashMap<String, oneshot::Sender<Value>>>,
    stream_waiters: Mutex<HashMap<String, mpsc::UnboundedSender<StreamItem>>>,
    ws_waiters: Mutex<HashMap<String, mpsc::UnboundedSender<WsEvent>>>,
    binary_seqs: Mutex<HashMap<String, u32>>,
    pings: Mutex<HashMap<String, Instant>>,
    rtt_ms: Mutex<Option<f64>>,
    closed: AtomicBool,
    close_notify: Notify,
    remote_can_browse: AtomicBool,
    msg_seq: AtomicU64,
    proxy: tokio::sync::Mutex<Option<ServerWebProxy>>,
    inbound_files: tokio::sync::Mutex<HashMap<String, InboundChatFile>>,
    sent_files: Mutex<HashMap<String, (String, PathBuf)>>,
}

pub struct ServerWebProxy {
    pub local_addr: SocketAddr,
    pub token: String,
    task: tokio::task::JoinHandle<()>,
}

impl ServerWebProxy {
    fn display_authority(&self) -> String {
        if self.local_addr.ip().is_unspecified() || self.local_addr.ip().is_loopback() {
            format!("{}.localhost:{}", cookies::namespace(&self.token), self.local_addr.port())
        } else {
            self.local_addr.to_string()
        }
    }
    pub fn entry_url(&self) -> String {
        format!("http://{}/?autoyou_token={}", self.display_authority(), self.token)
    }
    pub fn base_url(&self) -> String {
        format!("http://{}/", self.display_authority())
    }
}

impl Drop for ServerWebProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

pub type AsyncHttpRequestHandler = Box<
    dyn Fn(Arc<ServerSession>, String, Value) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync,
>;

pub struct ServerCallbacks {
    pub local_scopes: Vec<String>,
    pub on_chat: Box<dyn Fn(String, String, Value) + Send + Sync>,
    pub on_call: Box<dyn Fn(CallEvent) + Send + Sync>,
    pub on_rtt: Box<dyn Fn(f64) + Send + Sync>,
    pub on_transfer: Box<dyn Fn(Value) + Send + Sync>,
    pub on_closed: Box<dyn Fn(String) + Send + Sync>,
    /// Optional host-side HTTP-via-SCTP handler for non-chat-files URLs.
    /// Receives `(session, request_id, payload)` and sends `http_response` or `http_stream_*`.
    pub on_http_request: Option<AsyncHttpRequestHandler>,
    /// Optional Personal Agent Protocol (Poppy v1.0) control event handler
    /// (`pap_approval_request`, `pap_approval_result`, `pap_browser_control`, `pap_offline_bound`).
    pub on_pap_event: Option<Box<dyn Fn(String, Value) + Send + Sync>>,
    /// Optional Peer Link v3 `peer_control` observer (`peer_welcome`, `peer_mode`, `peer_hello`, `peer_shared_apps`).
    pub on_peer_control: Option<Box<dyn Fn(Value) + Send + Sync>>,
}

static DEFAULT_PROXY_BIND: Mutex<Option<SocketAddr>> = Mutex::new(None);

/// Configure the default bind address for `ServerSession::ensure_web_proxy`
/// (for example `127.0.0.1:8067`, or `0.0.0.0:8067` inside Docker).
pub fn set_default_proxy_bind(addr: Option<SocketAddr>) {
    *lock(&DEFAULT_PROXY_BIND) = addr;
}

/// The channel may already contain messages. Keep them in its bounded queue
/// until the engine has registered the session that its callbacks look up.
#[must_use]
pub(crate) struct PendingServerSession {
    pub(crate) session: Arc<ServerSession>,
    transfers: Arc<TransferStore>,
    callbacks: Arc<ServerCallbacks>,
}

impl PendingServerSession {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn connect(
        server_url: &str,
        otp: &str,
        password: &str,
        client_id: &str,
        display_name: &str,
        extra_ice: &[String],
        ice_profile: &std::path::Path,
        transfers: Arc<TransferStore>,
        callbacks: Arc<ServerCallbacks>,
    ) -> Result<Self, ApiError> {
        let base_url = server_url.trim_end_matches('/').to_string();
        let auth_input = Zeroizing::new(format!("{otp}:{password}"));
        let auth_hash = hex_encode(&Sha256::digest(auth_input.as_bytes()));
        let auth_body = json!({
            "hash": auth_hash,
            "client_id": client_id,
            "client_display_name": display_name,
        });
        let (status, auth_resp) = http_json(Method::POST, &format!("{base_url}/auth"), Some(&auth_body)).await?;
        if !status.is_success() || auth_resp.get("success").and_then(Value::as_bool) != Some(true) {
            let cause = auth_resp.get("error").and_then(Value::as_str).unwrap_or("no reason given");
            let cause = format!("{status}: {}", cause.chars().take(200).collect::<String>());
            let (code, message) = if status == StatusCode::TOO_MANY_REQUESTS {
                ("rate_limited", "Too many attempts. Wait a few minutes, then try again.")
            } else if status.is_server_error() {
                ("denied", "The server had a problem and couldn't connect you. Try again in a moment.")
            } else if auth_resp.get("success").is_none() {
                ("denied", "Nothing at that address answered as an AutoYou server. Check the address, then try again.")
            } else {
                ("denied", "The server didn't accept the code or password. Check them, or get a new pairing code or invite.")
            };
            return Err(ApiError::logged(code, message, cause));
        }
        let session_id = auth_resp
            .get("session_id")
            .or_else(|| auth_resp.get("sessionId"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ApiError::logged("invalid", COULD_NOT_FINISH, "the /auth answer lacked session_id"))?
            .to_string();
        let server_name = auth_resp
            .get("server_name")
            .or_else(|| auth_resp.get("serverName"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("AutoYou server")
            .to_string();
        let server_id_raw = auth_resp
            .get("server_id")
            .or_else(|| auth_resp.get("serverId"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(|s| format!("server:{s}"))
            .unwrap_or_else(|| format!("server:{}", &hex_encode(&Sha256::digest(base_url.as_bytes()))[..16]));

        let mut ice_servers = parse_ice_servers(auth_resp.get("iceServers"));
        if !extra_ice.is_empty() {
            ice_servers.push(IceServerSpec { urls: extra_ice.to_vec(), username: String::new(), credential: String::new() });
        }

        let parsed_host = parse_http_url(&base_url).ok().map(|u| u.host).unwrap_or_default();
        let mut rtc_cfg = server_rtc_config(&parsed_host, ice_servers);
        rtc_cfg.ice_profile = Some(ice_profile.to_path_buf());
        let (peer, local_sdp) =
            RtcPeer::create_offer(&rtc_cfg, &[DataChannelSpec::reliable(CHAT_CHANNEL_LABEL)]).await.map_err(|e| {
                let message = "This device couldn't get ready to connect. Check your network connection, then try again.";
                ApiError::logged("network", message, e)
            })?;
        let peer = Arc::new(peer);

        let signal_url = format!("{base_url}/signal/{session_id}");
        let offer_payload = json!({
            "type": "offer",
            "sdp": local_sdp,
            "client_display_name": display_name,
            "platform": std::env::consts::OS,
        });
        let (sig_status, answer_resp) = http_json(Method::POST, &signal_url, Some(&offer_payload)).await?;
        if !sig_status.is_success() || answer_resp.get("type").and_then(Value::as_str) != Some("answer") {
            let cause = answer_resp.get("error").and_then(Value::as_str).unwrap_or("no WebRTC answer returned");
            let cause = format!("{sig_status}: {}", cause.chars().take(200).collect::<String>());
            peer.close();
            return Err(ApiError::logged("network", COULD_NOT_FINISH, cause));
        }
        let answer_sdp = answer_resp
            .get("sdp")
            .and_then(Value::as_str)
            .ok_or_else(|| ApiError::logged("invalid", COULD_NOT_FINISH, "the WebRTC answer had no SDP"))?;
        peer.accept_answer(answer_sdp).await.map_err(|e| ApiError::logged("network", COULD_NOT_FINISH, e))?;

        let channel = peer
            .channel_by_label(CHAT_CHANNEL_LABEL)
            .await
            .ok_or_else(|| ApiError::logged("network", COULD_NOT_FINISH, "missing SCTP chat channel"))?;

        let poll_peer = peer.clone();
        let poll_url = signal_url.clone();
        tokio::spawn(async move {
            for _ in 0..12 {
                tokio::time::sleep(Duration::from_millis(600)).await;
                if poll_peer.is_closed() {
                    return;
                }
                if let Ok((StatusCode::OK, data)) = http_json(Method::GET, &poll_url, None).await
                    && let Some(msgs) = data.get("messages").and_then(Value::as_array)
                {
                    for m in msgs {
                        if m.get("type").and_then(Value::as_str) == Some("candidate")
                            && let Some(cand_str) = m.get("candidate").and_then(Value::as_str)
                        {
                            poll_peer.add_remote_candidate(cand_str).await;
                        }
                    }
                }
            }
        });

        Self::from_established_channel(
            server_id_raw,
            server_name,
            base_url,
            session_id,
            "otp".to_string(),
            peer,
            channel,
            transfers,
            callbacks,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn from_established_channel(
        id: String,
        server_name: String,
        server_url: String,
        session_id: String,
        pairing_mode: String,
        peer: Arc<RtcPeer>,
        channel: RtcChannel,
        transfers: Arc<TransferStore>,
        callbacks: Arc<ServerCallbacks>,
    ) -> Result<Self, ApiError> {
        tokio::time::timeout(Duration::from_secs(20), channel.wait_open())
            .await
            .map_err(|_| {
                peer.close();
                ApiError::logged(
                    "unreachable",
                    "The devices couldn't reach each other. Use the same Wi-Fi network, or add a call helper server in Settings.",
                    "signaling succeeded, but the DTLS/SCTP data channel did not open",
                )
            })?
            .map_err(|e| {
                peer.close();
                ApiError::logged("unreachable", "The connection closed before it was ready. Try again.", e)
            })?;

        let initial_remote_can_browse = pairing_mode != "peer_link";
        let session = Arc::new(ServerSession {
            scopes: Mutex::new(callbacks.local_scopes.clone()),
            requests: Mutex::new(HashMap::new()),
            id,
            server_name,
            server_url,
            session_id,
            pairing_mode,
            channel,
            peer,
            ack_waiters: Mutex::new(HashMap::new()),
            http_waiters: Mutex::new(HashMap::new()),
            stream_waiters: Mutex::new(HashMap::new()),
            ws_waiters: Mutex::new(HashMap::new()),
            binary_seqs: Mutex::new(HashMap::new()),
            pings: Mutex::new(HashMap::new()),
            rtt_ms: Mutex::new(None),
            closed: AtomicBool::new(false),
            close_notify: Notify::new(),
            remote_can_browse: AtomicBool::new(initial_remote_can_browse),
            msg_seq: AtomicU64::new(1),
            proxy: tokio::sync::Mutex::new(None),
            inbound_files: tokio::sync::Mutex::new(HashMap::new()),
            sent_files: Mutex::new(HashMap::new()),
        });

        let _ = session.send_ping().await;
        Ok(Self { session, transfers, callbacks })
    }

    pub(crate) fn start(self) -> Arc<ServerSession> {
        let Self { session, transfers, callbacks } = self;
        tokio::spawn(session.clone().run_pump(transfers, callbacks));

        let ping_weak = Arc::downgrade(&session);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(12)).await;
                let Some(s) = ping_weak.upgrade() else { return };
                if s.is_closed() {
                    return;
                }
                let _ = s.send_ping().await;
            }
        });
        session
    }
}

impl ServerSession {
    /// Authenticate and establish a live WebRTC SCTP `"chat"` DataChannel with full `AutoYou-Server`.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        server_url: &str,
        otp: &str,
        password: &str,
        client_id: &str,
        display_name: &str,
        extra_ice: &[String],
        ice_profile: &std::path::Path,
        transfers: Arc<TransferStore>,
        callbacks: Arc<ServerCallbacks>,
    ) -> Result<Arc<Self>, ApiError> {
        Ok(PendingServerSession::connect(
            server_url,
            otp,
            password,
            client_id,
            display_name,
            extra_ice,
            ice_profile,
            transfers,
            callbacks,
        )
        .await?
        .start())
    }

    /// Wrap an already-signaled pure-Rust DTLS 1.3 `RtcPeer` + `"chat"` `RtcChannel`
    /// (from `/otp`, Auto Pair, Local Pair, Telegram Link, Cloud Pair, or Bluetooth Pair)
    /// into a live `ServerSession`.
    #[allow(clippy::too_many_arguments)]
    pub async fn from_established_channel(
        id: String,
        server_name: String,
        server_url: String,
        session_id: String,
        pairing_mode: String,
        peer: Arc<RtcPeer>,
        channel: RtcChannel,
        transfers: Arc<TransferStore>,
        callbacks: Arc<ServerCallbacks>,
    ) -> Result<Arc<Self>, ApiError> {
        Ok(PendingServerSession::from_established_channel(
            id,
            server_name,
            server_url,
            session_id,
            pairing_mode,
            peer,
            channel,
            transfers,
            callbacks,
        )
        .await?
        .start())
    }

    pub fn dtls_version(&self) -> Option<DtlsNegotiated> {
        self.peer.dtls_version()
    }

    pub fn transport_path(&self) -> &'static str {
        match self.peer.dtls_version() {
            Some(DtlsNegotiated::Dtls13) => "webrtc/dtls1.3",
            Some(DtlsNegotiated::Dtls12) => "webrtc/dtls1.2",
            Some(DtlsNegotiated::Other(_)) | None => "webrtc/dtls",
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.peer.is_closed()
    }

    /// True when the remote peer serves HTTP pages over this SCTP tunnel (always true
    /// for full AutoYou servers; for Peer Link, true only once the remote peer advertises
    /// `"browser"` in `capabilities` or `can_serve_browser: true`).
    pub fn remote_can_browse(&self) -> bool {
        self.remote_can_browse.load(Ordering::Acquire)
    }

    pub fn rtt_ms(&self) -> Option<f64> {
        *lock(&self.rtt_ms)
    }

    pub fn close(&self, reason: &str) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        lock(&self.requests).clear();
        self.close_notify.notify_one();
        *lock(&self.rtt_ms) = None;
        lock(&self.pings).clear();
        lock(&self.ack_waiters).clear();
        lock(&self.http_waiters).clear();
        for (_, tx) in lock(&self.stream_waiters).drain() {
            let _ = tx.send(StreamItem::Error(reason.to_string()));
        }
        for (_, tx) in lock(&self.ws_waiters).drain() {
            let _ = tx.send(WsEvent::Close { code: 1001, reason: reason.to_string() });
        }
        if !self.peer.is_closed() {
            // str0m disconnect() stops network output without notifying the peer.
            // Send the existing cross-client goodbye before stopping the driver.
            let goodbye = self.build_message("peer_control", None, json!({"event": "peer_bye", "reason": reason}));
            let channel = self.channel.clone();
            let peer = self.peer.clone();
            tokio::spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(1), channel.send_text(&goodbye.to_string())).await;
                peer.close();
            });
        } else {
            self.peer.close();
        }
    }

    fn next_message_id(&self, prefix: &str) -> String {
        let n = self.msg_seq.fetch_add(1, Ordering::Relaxed);
        format!("{prefix}-{:x}-{n:x}", now_ms())
    }

    fn build_message(&self, message_type: &str, message_id: Option<String>, payload: Value) -> Value {
        json!({
            "header": {
                "message_id": message_id.unwrap_or_else(|| self.next_message_id("ayc")),
                "message_type": message_type,
                "timestamp": now_ms() as f64 / 1000.0,
                "session_id": self.session_id,
                "user_id": "autoyou_client",
            },
            "payload": payload,
        })
    }

    /// Send a JSON message over SCTP, automatically chunking & waiting for `CHUNK_ACK` when large.
    pub async fn send_message(&self, message: &Value) -> Result<(), ApiError> {
        if self.is_closed() {
            return Err(ApiError::new("offline", NOT_CONNECTED));
        }
        let serialized = serde_json::to_string(message).map_err(|e| ApiError::logged("invalid", SEND_FAILED, e))?;
        if serialized.len() <= DEFAULT_MAX_SCTP_JSON_BYTES {
            self.channel.send_text(&serialized).await.map_err(|e| ApiError::logged("network", SEND_FAILED, e))?;
            return Ok(());
        }
        if serialized.len() > MAX_REASSEMBLY_BYTES {
            return Err(ApiError::invalid("Message too large. Send a file instead."));
        }
        let raw_bytes = serialized.as_bytes();
        let checksum = hex_encode(&Sha256::digest(raw_bytes));
        let raw_chunk_size = 2400usize;
        let total_chunks = raw_bytes.len().div_ceil(raw_chunk_size);
        let chunk_id = self.next_message_id("chk");
        struct AckWindow<'a>(&'a ServerSession, &'a str);
        impl Drop for AckWindow<'_> {
            fn drop(&mut self) {
                lock(&self.0.ack_waiters).retain(|(id, _), _| id != self.1);
            }
        }
        let _cleanup = AckWindow(self, &chunk_id);
        let orig_id = message["header"]["message_id"].as_str().unwrap_or_default();
        let orig_type = message["header"]["message_type"].as_str().unwrap_or("chat");

        let mut chunk_frames = Vec::with_capacity(total_chunks);
        for (idx, slice) in raw_bytes.chunks(raw_chunk_size).enumerate() {
            let frame = json!({
                "header": {
                    "message_id": self.next_message_id("f"),
                    "message_type": "chunk",
                    "timestamp": now_ms() as f64 / 1000.0,
                    "session_id": self.session_id,
                    "user_id": "autoyou_client",
                },
                "payload": {
                    "original_message_id": orig_id,
                    "original_message_type": orig_type,
                    "chunk_data_b64": STANDARD.encode(slice),
                },
                "chunk_info": {
                    "chunk_id": chunk_id,
                    "total_chunks": total_chunks,
                    "chunk_index": idx,
                    "chunk_size": slice.len(),
                    "total_size": raw_bytes.len(),
                    "checksum": checksum,
                }
            });
            chunk_frames.push((idx, frame.to_string()));
        }

        for window in chunk_frames.chunks(ACK_WINDOW_SIZE) {
            let mut pending_indices: Vec<(usize, String)> = window.to_vec();
            for attempt in 0..=ACK_MAX_RETRIES {
                if self.is_closed() {
                    return Err(ApiError::new("offline", "The connection dropped while sending. Reconnect, then try again."));
                }
                let mut receivers = Vec::with_capacity(pending_indices.len());
                for (idx, text) in &pending_indices {
                    let (tx, rx) = oneshot::channel();
                    lock(&self.ack_waiters).insert((chunk_id.clone(), *idx), tx);
                    self.channel.send_text(text).await.map_err(|e| ApiError::logged("network", SEND_FAILED, e))?;
                    receivers.push((*idx, text.clone(), rx));
                }
                let deadline = tokio::time::Instant::now() + ACK_TIMEOUT;
                let mut unacked = Vec::new();
                for (idx, text, rx) in receivers {
                    if !matches!(tokio::time::timeout_at(deadline, rx).await, Ok(Ok(()))) {
                        lock(&self.ack_waiters).remove(&(chunk_id.clone(), idx));
                        unacked.push((idx, text));
                    }
                }
                if unacked.is_empty() {
                    break;
                }
                if attempt == ACK_MAX_RETRIES {
                    return Err(ApiError::logged(
                        "timeout",
                        "The other device didn't confirm that it got this. Check the connection, then send it again.",
                        "timed out waiting for SCTP chunk acknowledgement",
                    ));
                }
                pending_indices = unacked;
            }
        }
        Ok(())
    }

    pub fn permits(&self, requested: &str) -> bool {
        !self.is_closed() && lock(&self.scopes).iter().any(|s| s == requested)
    }
    pub fn permissions(&self) -> Vec<String> {
        lock(&self.scopes).clone()
    }
    pub fn set_permissions(&self, scopes: Vec<String>) {
        *lock(&self.scopes) = scopes;
        lock(&self.requests).clear();
    }

    pub async fn send_chat(&self, text: &str, context: Option<Value>) -> Result<(), ApiError> {
        self.send_chat_with_sender(text, None, context).await
    }

    pub async fn send_chat_with_sender(
        &self,
        text: &str,
        sender_name: Option<&str>,
        context: Option<Value>,
    ) -> Result<(), ApiError> {
        if !self.permits("chat") {
            return Err(ApiError::invalid("Chat is disabled for this device."));
        }
        let mut payload = json!({ "message": text });
        if let Some(ctx) = context {
            payload["context"] = ctx;
        }
        if self.pairing_mode == "peer_link" {
            let name = sender_name.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("AutoYou Connect");
            payload["metadata"] = json!({
                "source": "peer",
                "server_name": name,
                "peer_direct": true,
            });
        }
        let msg = self.build_message("chat", None, payload);
        self.send_message(&msg).await
    }

    pub(crate) async fn send_assistant_reply(&self, text: &str, name: &str) -> Result<(), ApiError> {
        if !self.permits("chat") {
            return Err(ApiError::invalid("Chat is disabled for this device."));
        }
        if self.pairing_mode != "peer_link" {
            return Err(ApiError::invalid("Choose a direct Peer Link."));
        }
        let payload = json!({"message":text,"metadata":{"source":"peer","server_name":name,"peer_direct":true,
            "auto_reply":true,"auto_reply_engine":"local_server","agent_display_name":name}});
        self.send_message(&self.build_message("chat", None, payload)).await
    }

    pub(crate) async fn send_http_stream(
        &self,
        req_id: &str,
        status: u16,
        mut headers: Vec<(String, String)>,
        mut body: hyper::body::Incoming,
    ) -> Result<(), ApiError> {
        headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("content-transfer-encoding") && !k.eq_ignore_ascii_case("transfer-encoding")
        });
        headers.push(("Content-Transfer-Encoding".into(), "base64".into()));
        let mut hmap = Map::new();
        let mut raw = Vec::with_capacity(headers.len());
        for (k, v) in &headers {
            hmap.insert(k.clone(), json!(v));
            raw.push(json!([k, v]));
        }
        let open = self.build_message(
            "http_stream_open",
            None,
            json!({
                "request_id": req_id,
                "status_code": status,
                "headers": hmap,
                "raw_headers": raw,
                "compressed": false,
            }),
        );
        self.send_message(&open).await?;
        let mut idx = 0u64;
        loop {
            let frame = match tokio::time::timeout(Duration::from_secs(900), body.frame()).await {
                Ok(Some(Ok(frame))) => frame,
                Ok(None) => break,
                _ => {
                    let abort = self.build_message(
                        "http_stream_abort",
                        None,
                        json!({"request_id":req_id,"reason":"Upstream interrupted"}),
                    );
                    return self.send_message(&abort).await;
                }
            };
            let Ok(bytes) = frame.into_data() else { continue };
            for chunk in bytes.chunks(32 * 1024) {
                let b64 = STANDARD.encode(chunk);
                let frame = self.build_message(
                    "http_stream_data",
                    None,
                    json!({
                        "request_id": req_id,
                        "seq": idx + 1,
                        "data": b64,
                        "data_b64": b64,
                    }),
                );
                self.send_message(&frame).await?;
                idx += 1;
            }
        }
        let end = self.build_message("http_stream_end", None, json!({"request_id":req_id}));
        self.send_message(&end).await
    }

    /// Small local pages and policy errors use a single response.
    pub async fn send_http_reply(
        &self,
        req_id: &str,
        status: u16,
        mut headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<(), ApiError> {
        headers.retain(|(k, _)| {
            !k.eq_ignore_ascii_case("content-transfer-encoding") && !k.eq_ignore_ascii_case("transfer-encoding")
        });

        let is_utf8_text = !body.contains(&0) && std::str::from_utf8(&body).is_ok();
        let (body_str, body_base64) = if is_utf8_text {
            (String::from_utf8(body).unwrap_or_default(), false)
        } else {
            headers.push(("Content-Transfer-Encoding".into(), "base64".into()));
            (STANDARD.encode(&body), true)
        };
        let mut hmap = Map::new();
        let mut raw = Vec::with_capacity(headers.len());
        for (k, v) in &headers {
            hmap.insert(k.clone(), json!(v));
            raw.push(json!([k, v]));
        }
        let resp = self.build_message(
            "http_response",
            Some(req_id.to_string()),
            json!({
                "request_id": req_id,
                "status_code": status,
                "headers": hmap,
                "raw_headers": raw,
                "body": body_str,
                "body_base64": body_base64,
                "compressed": false,
            }),
        );
        self.send_message(&resp).await
    }

    pub async fn send_call(&self, event: &CallEvent) -> Result<(), ApiError> {
        if !event.is_valid() {
            return Err(ApiError::invalid("Invalid call control message"));
        }
        if !self.permits("media") {
            return Err(ApiError::invalid("Calls are disabled for this device."));
        }
        let env = event.to_envelope();
        let msg = self.build_message("voice_call_control", None, Value::Object(env.payload));
        self.send_message(&msg).await
    }

    /// Send a sanitized PAP control message (`pap_approval_decision`, `pap_offline_bind`,
    /// `pap_browser_control_result`) over the authenticated `AutoYou-Server` WebRTC SCTP lane.
    pub async fn send_pap_control(&self, event_name: &str, payload: Value) -> Result<(), ApiError> {
        let mut clean = match autoyou_connect::wire::pap::sanitize_pap_value(&payload) {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        clean.insert("event".into(), Value::String(event_name.trim().to_string()));
        clean.insert("timestamp_ms".into(), json!(now_ms()));
        let msg = self.build_message("voice_call_control", None, Value::Object(clean));
        self.send_message(&msg).await
    }

    /// Send a Peer Link v3 `peer_control` message (`peer_welcome`, `peer_hello`, `peer_mode`, `peer_bye`).
    pub async fn send_peer_control(&self, payload: Value) -> Result<(), ApiError> {
        let msg = self.build_message("peer_control", None, payload);
        self.send_message(&msg).await
    }

    pub async fn send_ping(&self) -> Result<(), ApiError> {
        let mid = self.next_message_id("ping");
        {
            let mut pings = lock(&self.pings);
            pings.retain(|_, t| t.elapsed() < Duration::from_secs(60));
            pings.insert(mid.clone(), Instant::now());
        }
        let mut payload = json!({ "timestamp": now_ms() as f64 / 1000.0 });
        if let Some(rtt) = self.rtt_ms() {
            payload["rtt_ms"] = json!(rtt);
        }
        let msg = self.build_message("ping", Some(mid), payload);
        self.send_message(&msg).await
    }

    /// Perform an RPC to `/_autoyou/chat-files/v1/*` on `AutoYou-Server`.
    async fn chat_file_rpc(&self, method: &str, action: &str, body: Value, timeout_secs: u64) -> Result<Value, ApiError> {
        let req_id = self.next_message_id("cf");
        let (tx, rx) = oneshot::channel();
        lock(&self.http_waiters).insert(req_id.clone(), tx);
        struct Pending<'a>(&'a ServerSession, &'a str);
        impl Drop for Pending<'_> {
            fn drop(&mut self) {
                lock(&self.0.http_waiters).remove(self.1);
            }
        }
        let _pending = Pending(self, &req_id);
        let url = format!("{CHAT_FILES_PREFIX}/{action}");
        let body_str = serde_json::to_string(&body).unwrap_or_else(|_| "{}".into());
        let msg = self.build_message(
            "http_request",
            Some(req_id.clone()),
            json!({
                "request_id": req_id,
                "method": method,
                "url": url,
                "headers": { "Content-Type": "application/json" },
                "body": body_str,
                "compressed": false,
            }),
        );
        if let Err(e) = self.send_message(&msg).await {
            lock(&self.http_waiters).remove(&req_id);
            return Err(e);
        }
        let resp = match tokio::time::timeout(Duration::from_secs(timeout_secs), rx).await {
            Ok(Ok(val)) => val,
            _ => {
                lock(&self.http_waiters).remove(&req_id);
                return Err(ApiError::new(
                    "timeout",
                    "The other device stopped answering. Check the connection, then try again.",
                ));
            }
        };
        let status = resp.get("status_code").and_then(Value::as_u64).unwrap_or(500);
        let decoded_body = decode_body(&resp, 1024 * 1024)?;
        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&decoded_body);
            let cause = format!("chat-files {action} answered {status}: {}", text.chars().take(200).collect::<String>());
            return Err(ApiError::logged("denied", "The other device didn't accept the file. Try sending it again.", cause));
        }
        serde_json::from_slice(&decoded_body).map_err(|e| ApiError::logged("invalid", UNREADABLE_ANSWER, e))
    }

    /// Upload a file from disk to `AutoYou-Server` via `/_autoyou/chat-files/v1` (4x pipelined 256 KiB chunks)
    /// and attach it to a `chat` message!
    #[allow(clippy::too_many_arguments)]
    pub async fn send_file(
        self: &Arc<Self>,
        transfers: Arc<TransferStore>,
        source_path: PathBuf,
        filename: String,
        mime: String,
        media_kind: String,
        caption: String,
        duration_ms: Option<u64>,
        my_id: String,
        my_name: String,
        on_emit: impl Fn(Value) + Send + Sync + 'static,
    ) -> Result<TransferItem, ApiError> {
        if !self.permits("files") {
            return Err(ApiError::invalid("Files are disabled for this device."));
        }
        let (size, sha256) = sha256_file(&source_path).await?;
        if size > MAX_TRANSFER_BYTES {
            return Err(ApiError::invalid(OVER_SIZE_LIMIT));
        }
        let transfer_id = new_transfer_id();
        let token_bytes = autoyou_connect::auth::random_bytes::<32>().map_err(|_| ApiError::invalid(NO_SECURE_KEY))?;
        let transfer_token = hex_encode(&token_bytes);
        let safe_name = sanitize_filename(&filename);
        let (mime, _) = infer_mime_and_kind(&safe_name, Some(&mime), None);

        lock(&self.sent_files).insert(transfer_id.clone(), (transfer_token.clone(), source_path.clone()));
        let cancel_rx = transfers.register_cancel(&transfer_id);

        let initial = TransferItem {
            id: transfer_id.clone(),
            conversation: self.id.clone(),
            direction: "upload".into(),
            filename: safe_name.clone(),
            mime: mime.clone(),
            media_kind: media_kind.clone(),
            size,
            transferred: 0,
            speed_bps: 0,
            status: "sending".into(),
            sha256: sha256.clone(),
            verified: false,
            from_id: my_id,
            from_name: my_name,
            mine: true,
            caption: caption.clone(),
            duration_ms,
            error: None,
            at_ms: now_ms(),
            local_path: Some(source_path.clone()),
        };
        let pub_json = transfers.upsert(initial);
        on_emit(json!({"type": "transfer", "transfer": pub_json}));

        let result: Result<(), ApiError> = async {
            let limits = self.chat_file_rpc("GET", "limits", json!({}), 20).await?;
            if let Some(max_b) = limits.get("max_bytes").and_then(Value::as_u64)
                && size > max_b
            {
                return Err(ApiError::invalid("That file is larger than the other device accepts. Send a smaller one."));
            }
            self.chat_file_rpc(
                "POST",
                "begin",
                json!({
                    "id": transfer_id,
                    "token": transfer_token,
                    "filename": safe_name,
                    "mimetype": mime,
                    "size": size,
                }),
                30,
            )
            .await?;

            let mut file =
                tokio::fs::File::open(&source_path).await.map_err(|e| ApiError::logged("storage", UNREADABLE_FILE, e))?;
            let mut offset = 0u64;
            let started = Instant::now();
            while offset < size {
                if *cancel_rx.borrow() {
                    let _ = self.chat_file_rpc("POST", "remove", json!({"id": transfer_id, "token": transfer_token}), 5).await;
                    return Err(ApiError::new("cancelled", "You cancelled this file."));
                }
                let mut batch = Vec::new();
                for _ in 0..4 {
                    if offset >= size {
                        break;
                    }
                    let want = ((size - offset) as usize).min(CHAT_FILE_CHUNK_BYTES);
                    let mut buf = vec![0u8; want];
                    file.read_exact(&mut buf).await.map_err(|e| ApiError::logged("storage", UNREADABLE_FILE, e))?;
                    let start = offset;
                    offset += want as u64;
                    let this = self.clone();
                    let tid = transfer_id.clone();
                    let ttok = transfer_token.clone();
                    let encoded = STANDARD.encode(&buf);
                    batch.push(tokio::spawn(async move {
                        let mut attempt = 0u32;
                        let ans = loop {
                            match this
                                .chat_file_rpc(
                                    "POST",
                                    "append",
                                    json!({"id": tid, "token": ttok, "offset": start, "data": encoded}),
                                    45,
                                )
                                .await
                            {
                                Ok(v) => break v,
                                Err(e) if e.code == "timeout" && attempt < 2 && !this.is_closed() => {
                                    attempt += 1;
                                    tokio::time::sleep(Duration::from_millis(250 * u64::from(attempt))).await;
                                }
                                Err(e) => return Err(e),
                            }
                        };
                        if ans.get("offset").and_then(Value::as_u64) != Some(start + want as u64) {
                            return Err(ApiError::new("network", FILE_NOT_CONFIRMED));
                        }
                        Ok::<(), ApiError>(())
                    }));
                }
                for task in batch {
                    task.await.map_err(|e| ApiError::logged("network", SEND_FAILED, e))??;
                }
                let elapsed = started.elapsed().as_secs_f64().max(0.001);
                let speed = (offset as f64 / elapsed) as u64;
                if let Some(updated) = transfers.update(&transfer_id, |item| {
                    item.transferred = offset;
                    item.speed_bps = speed;
                }) {
                    on_emit(json!({"type": "transfer", "transfer": updated}));
                }
            }

            let finished = self
                .chat_file_rpc(
                    "POST",
                    "finish",
                    json!({"id": transfer_id, "token": transfer_token, "sha256": sha256}),
                    finish_rpc_timeout_secs(size),
                )
                .await?;
            if finished.get("complete").and_then(Value::as_bool) != Some(true) {
                return Err(ApiError::new("network", FILE_NOT_CONFIRMED));
            }

            let msg_text = if caption.trim().is_empty() { format!("Shared file: {safe_name}") } else { caption.clone() };
            let context = json!([{
                "type": "attachments",
                "attachments": [{
                    "filename": safe_name,
                    "mimetype": mime,
                    "size_bytes": size,
                    "file_ref": { "id": transfer_id, "token": transfer_token },
                    "meta": { "kind": media_kind }
                }]
            }]);
            self.send_chat(&msg_text, Some(context)).await?;
            Ok(())
        }
        .await;

        transfers.finish_cancel(&transfer_id);
        match result {
            Ok(()) => {
                if let Some(updated) = transfers.update(&transfer_id, |item| {
                    item.transferred = size;
                    item.status = "completed".into();
                    item.verified = true;
                }) {
                    on_emit(json!({"type": "transfer", "transfer": updated}));
                }
                transfers.get(&transfer_id).ok_or_else(|| ApiError::invalid(MISSING_TRANSFER))
            }
            Err(err) => {
                if let Some(updated) = transfers.update(&transfer_id, |item| {
                    item.status = if err.code == "cancelled" { "cancelled".into() } else { "failed".into() };
                    item.speed_bps = 0;
                    item.error = Some(err.message.clone());
                }) {
                    on_emit(json!({"type": "transfer", "transfer": updated}));
                }
                Err(err)
            }
        }
    }

    /// Start (or return existing) local loopback HTTP-via-SCTP secure remote web proxy to this `AutoYou-Server`.
    /// Honors `AUTOYOU_CONNECT_PROXY_BIND` (e.g. `127.0.0.1:8067` or `0.0.0.0:8067` inside Docker) while still
    /// requiring a loopback `Host` header and per-session proxy token on every request.
    pub async fn ensure_web_proxy(self: &Arc<Self>, own_ports: &Mutex<Vec<u16>>) -> Result<(String, String), ApiError> {
        let preferred = (*lock(&DEFAULT_PROXY_BIND))
            .or_else(|| std::env::var("AUTOYOU_CONNECT_PROXY_BIND").ok().and_then(|raw| raw.trim().parse::<SocketAddr>().ok()));
        self.ensure_web_proxy_on(own_ports, preferred).await
    }

    pub async fn ensure_web_proxy_on(
        self: &Arc<Self>,
        own_ports: &Mutex<Vec<u16>>,
        preferred_bind: Option<SocketAddr>,
    ) -> Result<(String, String), ApiError> {
        let mut guard = self.proxy.lock().await;
        if let Some(existing) = guard.as_ref() {
            return Ok((existing.entry_url(), existing.token.clone()));
        }
        let desired = preferred_bind.unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
        let listener = match TcpListener::bind(desired).await {
            Ok(l) => l,
            Err(_) if desired.port() != 0 => TcpListener::bind(SocketAddr::new(desired.ip(), 0))
                .await
                .map_err(|e| ApiError::logged("network", CANNOT_OPEN_PAGES, e))?,
            Err(e) => return Err(ApiError::logged("network", CANNOT_OPEN_PAGES, e)),
        };
        let local_addr = listener.local_addr().map_err(|e| ApiError::logged("network", CANNOT_OPEN_PAGES, e))?;
        lock(own_ports).push(local_addr.port());
        let token = b64(&autoyou_connect::auth::random_bytes::<24>().map_err(|_| ApiError::invalid(NO_SECURE_KEY))?);
        let proxy_token = Arc::new(token.clone());
        let weak = Arc::downgrade(self);
        let task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = listener.accept().await else { continue };
                let Some(session) = weak.upgrade() else { return };
                if session.is_closed() {
                    return;
                }
                let _ = socket.set_nodelay(true);
                let tok = proxy_token.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req| {
                        let (session, tok) = (session.clone(), tok.clone());
                        async move { Ok::<_, Infallible>(handle_proxy_http(session, &tok, req).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(socket), svc)
                        .with_upgrades()
                        .await;
                });
            }
        });
        let created = ServerWebProxy { local_addr, token: token.clone(), task };
        let url = created.entry_url();
        *guard = Some(created);
        Ok((url, token))
    }

    async fn run_pump(self: Arc<Self>, transfers: Arc<TransferStore>, callbacks: Arc<ServerCallbacks>) {
        let mut reassembler = ChunkReassembler::default();
        let mut peer_closed = self.peer.closed_watch();
        let mut reason = "The connection closed.";
        while !self.is_closed() {
            let message = tokio::select! {
                _ = self.close_notify.notified() => break,
                _ = peer_closed.changed() => break,
                received = tokio::time::timeout(if lock(&self.stream_waiters).is_empty() && lock(&self.http_waiters).is_empty() {SESSION_RECEIVE_TIMEOUT} else {Duration::from_secs(900)}, self.channel.recv()) => match received {
                    Ok(message) => message,
                    Err(_) if !lock(&self.stream_waiters).is_empty() || !lock(&self.http_waiters).is_empty() || !lock(&self.requests).is_empty()=>continue,
                    Err(_) => { reason = "The other device stopped responding. Connect again when it is available."; break; }
                },
            };
            let Some(RtcMessage { is_string, data }) = message else { break };
            if !is_string {
                self.handle_binary_frame(&data).await;
                continue;
            }
            let Ok(text) = std::str::from_utf8(&data) else { continue };
            let Ok(parsed) = serde_json::from_str::<Value>(text) else { continue };
            let msg_type = parsed["header"]["message_type"].as_str().unwrap_or_default();
            if msg_type == "chunk" {
                if let Ok(ci) = serde_json::from_value::<ChunkInfo>(parsed["chunk_info"].clone()) {
                    let ack = self.build_message(
                        "chunk_ack",
                        None,
                        json!({
                            "chunk_id": ci.chunk_id,
                            "chunk_index": ci.chunk_index,
                            "total_chunks": ci.total_chunks,
                            "checksum": ci.checksum,
                            "original_message_id": parsed["payload"]["original_message_id"],
                        }),
                    );
                    let Some(encoded) = parsed["payload"]["chunk_data_b64"].as_str() else { continue };
                    let Ok(message) = reassembler.add_chunk(ci, encoded) else { continue };
                    let ack_this = self.clone();
                    tokio::spawn(async move {
                        let _ = ack_this.send_message(&ack).await;
                    });
                    if let Some(reassembled) = message {
                        self.dispatch_inbound(reassembled, &transfers, &callbacks).await;
                    }
                }
                continue;
            }
            if msg_type == "chunk_ack" {
                if let (Some(cid), Some(idx)) =
                    (parsed["payload"]["chunk_id"].as_str(), parsed["payload"]["chunk_index"].as_u64())
                    && let Some(waiter) = lock(&self.ack_waiters).remove(&(cid.to_string(), idx as usize))
                {
                    let _ = waiter.send(());
                }
                continue;
            }
            self.dispatch_inbound(parsed, &transfers, &callbacks).await;
        }
        self.close(reason);
        let pending: Vec<_> = self
            .inbound_files
            .lock()
            .await
            .iter()
            .filter(|(_, file)| !file.complete)
            .map(|(key, file)| (key.clone(), file.local_id.clone()))
            .collect();
        for (key, id) in pending {
            self.abandon_file(&transfers, &key, &id).await;
        }
        (callbacks.on_closed)(reason.into());
    }

    async fn handle_binary_frame(self: &Arc<Self>, data: &[u8]) {
        let Some((kind, req_id, seq, payload)) = decode_ayb1_frame(data) else { return };
        if kind != AYB1_RESPONSE_BODY {
            return;
        }
        let valid = {
            let mut seqs = lock(&self.binary_seqs);
            match seqs.get_mut(&req_id) {
                Some(expected) if *expected == seq => {
                    *expected += 1;
                    true
                }
                _ => false,
            }
        };
        if !valid {
            return;
        }
        if let Some(tx) = lock(&self.stream_waiters).get(&req_id) {
            let _ = tx.send(StreamItem::Data(payload));
        }
        if seq % BINARY_HTTP_WINDOW_FRAMES == 0 {
            let ack = self.build_message("http_body_ack", None, json!({ "request_id": req_id, "seq": seq }));
            let this = self.clone();
            tokio::spawn(async move {
                let _ = this.send_message(&ack).await;
            });
        }
    }

    async fn dispatch_inbound(self: &Arc<Self>, msg: Value, transfers: &Arc<TransferStore>, callbacks: &Arc<ServerCallbacks>) {
        let msg_type = msg["header"]["message_type"].as_str().unwrap_or_default();
        let payload = &msg["payload"];
        match msg_type {
            "ping" => {
                let mid = msg["header"]["message_id"].as_str().unwrap_or_default().to_string();
                let pong = self.build_message(
                    "pong",
                    None,
                    json!({ "ping_id": mid, "nonce": payload.get("nonce"), "timestamp": now_ms() as f64 / 1000.0 }),
                );
                let this = self.clone();
                tokio::spawn(async move {
                    let _ = this.send_message(&pong).await;
                });
            }
            "pong" => {
                let ping_id = payload.get("ping_id").and_then(Value::as_str).unwrap_or_default();
                let sent = {
                    let mut map = lock(&self.pings);
                    if !ping_id.is_empty() {
                        map.remove(ping_id)
                    } else {
                        let key = map.keys().next().cloned();
                        key.and_then(|k| map.remove(&k))
                    }
                };
                if let Some(t) = sent {
                    let rtt = t.elapsed().as_secs_f64() * 1000.0;
                    *lock(&self.rtt_ms) = Some(rtt);
                    (callbacks.on_rtt)(rtt);
                }
            }
            "chat" => {
                if !self.permits("chat") {
                    return;
                }
                let text = payload
                    .get("message")
                    .or_else(|| payload.get("text"))
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let sender = payload
                    .get("agent_name")
                    .or_else(|| payload.get("sender_name"))
                    .or_else(|| payload.pointer("/metadata/server_name"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&self.server_name)
                    .to_string();
                (callbacks.on_chat)(sender.clone(), text, payload.clone());

                if !self.permits("files") {
                    return;
                }
                // Automatically pull any attached `file_ref` items sent by AutoYou-Server!
                if let Some(ctx) = payload.get("context").and_then(Value::as_array) {
                    for entry in ctx {
                        if let Some(atts) = entry.get("attachments").and_then(Value::as_array) {
                            for att in atts {
                                if att.get("file_ref").is_some() || att.get("data").and_then(Value::as_str).is_some() {
                                    let this = self.clone();
                                    let store = transfers.clone();
                                    let cb = callbacks.clone();
                                    let att_val = att.clone();
                                    let from_name = sender.clone();

                                    tokio::spawn(async move {
                                        let result = if att_val.get("file_ref").is_some() {
                                            this.clone()
                                                .pull_server_attachment(store.clone(), att_val, from_name.clone(), cb.clone())
                                                .await
                                        } else {
                                            store_inline_attachment(&store, &this.id, &att_val, &from_name)
                                                .await
                                                .map(|item| (cb.on_transfer)(item))
                                        };
                                        if let Err(error) = result {
                                            tracing::debug!(%error, "attachment not received");
                                            if error.code == "cancelled" {
                                                return;
                                            }
                                            let text = "An attachment couldn't be downloaded. Ask for it to be sent again.";
                                            (cb.on_chat)(from_name, text.into(), Value::Null);
                                        }
                                    });
                                }
                            }
                        }
                    }
                }
            }
            "voice_call_control" => {
                let ev_name = payload.get("event").and_then(Value::as_str).unwrap_or_default().trim().to_ascii_lowercase();
                if ev_name.starts_with("pap_") {
                    if self.permits("pap")
                        && let Some(cb) = &callbacks.on_pap_event
                    {
                        cb(ev_name, autoyou_connect::wire::pap::sanitize_pap_value(payload));
                    }
                } else {
                    if !self.permits("media") {
                        return;
                    }
                    let fake_env = autoyou_connect::wire::Envelope::new(
                        autoyou_connect::wire::MessageType::VoiceCallControl,
                        payload.clone(),
                    );
                    if let Some(call) = CallEvent::from_envelope(&fake_env) {
                        (callbacks.on_call)(call);
                    }
                }
            }
            "http_request_cancel" => {
                if let Some(id) = payload["request_id"].as_str() {
                    lock(&self.requests).remove(id);
                }
            }
            "http_request" => {
                let url = payload.get("url").and_then(Value::as_str).unwrap_or_default();
                if url.starts_with(CHAT_FILES_PREFIX) {
                    if !self.permits("files") {
                        let id =
                            payload["request_id"].as_str().or_else(|| msg["header"]["message_id"].as_str()).unwrap_or_default();
                        let _ = self.send_http_reply(id, 403, vec![], vec![]).await;
                        return;
                    }
                    let this = self.clone();
                    let store = transfers.clone();
                    let cb = callbacks.clone();
                    let req_msg = msg.clone();
                    tokio::spawn(async move {
                        this.handle_inbound_chat_file_rpc(req_msg, store, cb).await;
                    });
                } else if let Some(handler) = &callbacks.on_http_request {
                    let req_id = payload
                        .get("request_id")
                        .and_then(Value::as_str)
                        .or_else(|| msg["header"]["message_id"].as_str())
                        .unwrap_or_default()
                        .to_string();
                    let (cancel, cancelled) = oneshot::channel();
                    {
                        let mut pending = lock(&self.requests);
                        if pending.len() >= 128 || req_id.is_empty() || req_id.len() > 256 || pending.contains_key(&req_id) {
                            return;
                        }
                        pending.insert(req_id.clone(), cancel);
                    }
                    let fut = handler(self.clone(), req_id.clone(), payload.clone());
                    let this = self.clone();
                    tokio::spawn(async move {
                        tokio::select! { biased; _ = cancelled => return, ()=fut=>{} }
                        lock(&this.requests).remove(&req_id);
                    });
                }
            }
            "http_response" => {
                let req_id = payload
                    .get("request_id")
                    .and_then(Value::as_str)
                    .or_else(|| msg["header"]["message_id"].as_str())
                    .unwrap_or_default();
                if let Some(waiter) = lock(&self.http_waiters).remove(req_id) {
                    let _ = waiter.send(payload.clone());
                } else if let Some(stream_tx) = lock(&self.stream_waiters).remove(req_id) {
                    let status = payload.get("status_code").and_then(Value::as_u64).unwrap_or(200) as u16;
                    let headers = extract_response_headers(payload);
                    let Ok(body) = decode_body(payload, MAX_REASSEMBLY_BYTES) else {
                        let _ = stream_tx.send(StreamItem::Error("Invalid response body".into()));
                        return;
                    };
                    let _ = stream_tx.send(StreamItem::Start { status, headers, decoded_body: true });
                    if !body.is_empty() {
                        let _ = stream_tx.send(StreamItem::Data(Bytes::from(body)));
                    }
                    let _ = stream_tx.send(StreamItem::End);
                }
            }
            "http_stream_open" => {
                let req_id = payload.get("request_id").and_then(Value::as_str).unwrap_or_default();
                let status = payload.get("status_code").and_then(Value::as_u64).unwrap_or(200) as u16;
                let headers = extract_response_headers(payload);
                if !lock(&self.stream_waiters).contains_key(req_id) {
                    return;
                }
                if payload["binary"] == true
                    || headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("X-AutoYou-Binary-HTTP") && v.trim() == "1")
                    || payload["headers"]
                        .as_object()
                        .is_some_and(|map| map.iter().any(|(k, v)| k.eq_ignore_ascii_case("X-AutoYou-Binary-HTTP") && v == "1"))
                {
                    lock(&self.binary_seqs).insert(req_id.to_string(), 1);
                }
                if let Some(tx) = lock(&self.stream_waiters).get(req_id) {
                    let _ = tx.send(StreamItem::Start { status, headers, decoded_body: false });
                }
            }
            "http_stream_data" => {
                let req_id = payload.get("request_id").and_then(Value::as_str).unwrap_or_default();
                if let Some(tx) = lock(&self.stream_waiters).get(req_id) {
                    let chunk =
                        if let Some(b64_str) = payload.get("data_b64").or_else(|| payload.get("data")).and_then(Value::as_str) {
                            STANDARD.decode(b64_str).unwrap_or_else(|_| b64_str.as_bytes().to_vec())
                        } else {
                            Vec::new()
                        };
                    if !chunk.is_empty() {
                        let _ = tx.send(StreamItem::Data(Bytes::from(chunk)));
                    }
                }
            }
            "http_stream_end" => {
                let req_id = payload.get("request_id").and_then(Value::as_str).unwrap_or_default();
                lock(&self.binary_seqs).remove(req_id);
                if let Some(tx) = lock(&self.stream_waiters).remove(req_id) {
                    let _ = tx.send(StreamItem::End);
                }
            }
            "http_stream_abort" => {
                let req_id = payload.get("request_id").and_then(Value::as_str).unwrap_or_default();
                lock(&self.binary_seqs).remove(req_id);
                if let Some(tx) = lock(&self.stream_waiters).remove(req_id) {
                    let reason = payload.get("error").and_then(Value::as_str).unwrap_or("stream aborted").to_string();
                    let _ = tx.send(StreamItem::Error(reason));
                }
            }
            "http_sse_start" => {
                let req_id = payload.get("request_id").and_then(Value::as_str).unwrap_or_default();
                let headers = vec![
                    ("content-type".to_string(), "text/event-stream".to_string()),
                    ("cache-control".to_string(), "no-store".to_string()),
                ];
                if let Some(tx) = lock(&self.stream_waiters).get(req_id) {
                    let _ = tx.send(StreamItem::Start { status: 200, headers, decoded_body: false });
                }
            }
            "http_sse_event" => {
                let req_id = payload.get("request_id").and_then(Value::as_str).unwrap_or_default();
                if let Some(tx) = lock(&self.stream_waiters).get(req_id) {
                    let mut frame = String::new();
                    if let Some(ev) = payload.get("event").and_then(Value::as_str).filter(|s| !s.is_empty()) {
                        frame.push_str(&format!("event: {ev}\n"));
                    }
                    let data = payload.get("data").and_then(Value::as_str).unwrap_or_default();
                    for line in data.split('\n') {
                        frame.push_str(&format!("data: {line}\n"));
                    }
                    frame.push('\n');
                    let _ = tx.send(StreamItem::Data(Bytes::from(frame)));
                }
            }
            "http_sse_end" => {
                let req_id = payload.get("request_id").and_then(Value::as_str).unwrap_or_default();
                if let Some(tx) = lock(&self.stream_waiters).remove(req_id) {
                    let _ = tx.send(StreamItem::End);
                }
            }
            "http_ws_upgrade" => {
                let req_id = payload.get("request_id").and_then(Value::as_str).unwrap_or_default();
                let status = payload.get("status").and_then(Value::as_str).unwrap_or_default().trim().to_ascii_lowercase();
                let ok = matches!(status.as_str(), "connected" | "accepted" | "ok");
                let subprotocol = payload
                    .get("subprotocol")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if ok {
                    if let Some(tx) = lock(&self.ws_waiters).get(req_id) {
                        let _ = tx.send(WsEvent::Open { ok: true, subprotocol });
                    }
                } else if let Some(tx) = lock(&self.ws_waiters).remove(req_id) {
                    let _ = tx.send(WsEvent::Open { ok: false, subprotocol: None });
                }
            }
            "http_ws_data" => {
                let req_id = payload.get("request_id").and_then(Value::as_str).unwrap_or_default();
                if let Some(tx) = lock(&self.ws_waiters).get(req_id) {
                    let (is_binary, bytes) = decode_ws_data_payload(payload);
                    let _ = tx.send(WsEvent::Data { is_binary, bytes });
                }
            }
            "http_ws_close" => {
                let req_id = payload.get("request_id").and_then(Value::as_str).unwrap_or_default();
                let code = payload.get("code").and_then(Value::as_u64).unwrap_or(1000) as u16;
                let reason = payload.get("reason").and_then(Value::as_str).unwrap_or_default().to_string();
                if let Some(tx) = lock(&self.ws_waiters).remove(req_id) {
                    let _ = tx.send(WsEvent::Close { code, reason });
                }
            }
            "peer_control" => {
                let event = payload.get("event").and_then(Value::as_str).unwrap_or_default();
                match event {
                    "peer_bye" => {
                        let reason = payload.get("reason").and_then(Value::as_str).unwrap_or("The other device disconnected.");
                        self.close(reason);
                    }
                    "peer_hello" | "peer_welcome" | "peer_mode" | "peer_shared_apps" => {
                        let caps_has_browser = payload
                            .get("capabilities")
                            .and_then(Value::as_array)
                            .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some("browser")));
                        let explicit_browser = payload.get("can_serve_browser").and_then(Value::as_bool);
                        match event {
                            "peer_welcome" | "peer_mode" => {
                                let can_browse = explicit_browser.unwrap_or(caps_has_browser);
                                self.remote_can_browse.store(can_browse, Ordering::Release);
                            }
                            "peer_hello" | "peer_shared_apps" => {
                                if let Some(can_browse) = explicit_browser {
                                    self.remote_can_browse.store(can_browse, Ordering::Release);
                                }
                            }
                            _ => {}
                        }
                        tracing::debug!(
                            event,
                            session_id = %self.session_id,
                            remote_can_browse = self.remote_can_browse(),
                            "peer_control received"
                        );
                        if let Some(cb) = &callbacks.on_peer_control {
                            cb(payload.clone());
                        }
                    }
                    "agents_request" => {
                        if let Some(reply) = build_agents_reply(payload) {
                            let this = self.clone();
                            tokio::spawn(async move {
                                let _ = this.send_peer_control(reply).await;
                            });
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    async fn pull_server_attachment(
        self: Arc<Self>,
        transfers: Arc<TransferStore>,
        att: Value,
        from_name: String,
        callbacks: Arc<ServerCallbacks>,
    ) -> Result<(), ApiError> {
        let fref = att.get("file_ref").ok_or_else(|| ApiError::invalid("That attachment is no longer available."))?;
        let fid = fref.get("id").and_then(Value::as_str).unwrap_or_default();
        let ftok = fref.get("token").and_then(Value::as_str).unwrap_or_default();
        if !valid_hex(fid, 32) || !valid_hex(ftok, 64) {
            return Err(ApiError::invalid("That attachment is no longer available."));
        }
        // Connect peers already pushed and verified this reference over the file RPC.
        if let Some(entry) = self.inbound_files.lock().await.get(fid) {
            if entry.complete && entry.token == ftok {
                return Ok(());
            }
            return Err(ApiError::invalid("Invalid attachment reference."));
        }
        let filename = sanitize_filename(att.get("filename").and_then(Value::as_str).unwrap_or("attachment"));
        let (mime, media_kind) = infer_mime_and_kind(&filename, att.get("mimetype").and_then(Value::as_str), None);
        let size = att["size_bytes"].as_u64().ok_or_else(|| ApiError::invalid("Missing attachment size."))?;
        if size > MAX_TRANSFER_BYTES {
            return Err(ApiError::invalid("That attachment is larger than 5 GB, the most you can receive at once."));
        }

        let _reservation = transfers.reserve_download(size)?;
        let local_id = new_transfer_id();
        let part_path = transfers.root().join(format!("{local_id}.part"));
        let final_path = transfers.root().join(format!("{local_id}_{filename}"));
        let mut file = tokio::fs::File::create_new(&part_path).await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;

        let item = TransferItem {
            id: local_id.clone(),
            conversation: self.id.clone(),
            direction: "download".into(),
            filename: filename.clone(),
            mime,
            media_kind,
            size,
            transferred: 0,
            speed_bps: 0,
            status: "receiving".into(),
            sha256: String::new(),
            verified: false,
            from_id: self.id.clone(),
            from_name,
            mine: false,
            caption: String::new(),
            duration_ms: None,
            error: None,
            at_ms: now_ms(),
            local_path: None,
        };
        let mut cancelled = transfers.register_cancel(&local_id);
        let pub_json = transfers.upsert(item);
        (callbacks.on_transfer)(pub_json);
        let result: Result<(), ApiError> = async {
            let mut offset = 0u64;
            let mut hasher = Sha256::new();
            let started = Instant::now();
            while offset < size || (size == 0 && offset == 0) {
                let chunk = tokio::select! {
                    biased;
                    _ = cancelled.changed() => return Err(ApiError::new("cancelled", "You cancelled this file.")),
                    chunk = self.chat_file_rpc("POST", "read", json!({"id": fid, "token": ftok, "offset": offset}), 30) => chunk?,
                };
                let bytes = read_chunk(&chunk, offset, size)?;
                file.write_all(&bytes).await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
                hasher.update(&bytes);
                offset += bytes.len() as u64;
                let elapsed = started.elapsed().as_secs_f64().max(0.001);
                let speed = (offset as f64 / elapsed) as u64;
                if let Some(updated) = transfers.update(&local_id, |it| {
                    it.transferred = offset;
                    it.speed_bps = speed;
                }) {
                    (callbacks.on_transfer)(updated);
                }
                if chunk.get("end").and_then(Value::as_bool) == Some(true) || bytes.is_empty() {
                    break;
                }
            }
            file.flush().await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
            drop(file);
            let digest = hex_encode(&hasher.finalize());
            let expected = att["sha256"].as_str().or_else(|| fref["sha256"].as_str());
            if offset != size || expected.is_some_and(|sha| !digest.eq_ignore_ascii_case(sha)) {
                return Err(ApiError::invalid("The attachment is incomplete or damaged."));
            }
            if *cancelled.borrow() {
                return Err(ApiError::new("cancelled", "You cancelled this file."));
            }
            tokio::fs::rename(&part_path, &final_path).await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
            if let Some(updated) = transfers.update(&local_id, |it| {
                it.size = offset;
                it.transferred = offset;
                it.status = "completed".into();
                it.sha256 = digest;
                it.verified = expected.is_some();
                it.local_path = Some(final_path);
            }) {
                (callbacks.on_transfer)(updated);
            }
            Ok(())
        }
        .await;
        transfers.finish_cancel(&local_id);
        if let Err(err) = &result {
            let _ = tokio::fs::remove_file(part_path).await;
            if let Some(updated) = transfers.update(&local_id, |item| {
                item.status = if err.code == "cancelled" { "cancelled" } else { "failed" }.into();
                item.error = Some(err.message.clone());
            }) {
                (callbacks.on_transfer)(updated);
            }
        }
        result
    }

    async fn abandon_file(&self, store: &TransferStore, key: &str, id: &str) {
        let mut inbound = self.inbound_files.lock().await;
        if inbound.get(key).is_some_and(|f| f.local_id == id && !f.complete)
            && let Some(file) = inbound.remove(key)
        {
            store.finish_cancel(id);
            store.cancel(id);
            let _ = tokio::fs::remove_file(file.part_path).await;
        }
    }

    async fn handle_inbound_chat_file_rpc(
        self: Arc<Self>,
        req_msg: Value,
        transfers: Arc<TransferStore>,
        callbacks: Arc<ServerCallbacks>,
    ) {
        let payload = &req_msg["payload"];
        let req_id = payload
            .get("request_id")
            .and_then(Value::as_str)
            .or_else(|| req_msg["header"]["message_id"].as_str())
            .unwrap_or_default()
            .to_string();
        let method = payload.get("method").and_then(Value::as_str).unwrap_or("POST");
        let url = payload.get("url").and_then(Value::as_str).unwrap_or_default();
        let action = url.strip_prefix(&format!("{CHAT_FILES_PREFIX}/")).unwrap_or_default();

        let reply_result: Result<Value, String> = async {
            let raw = decode_body(payload,1024*1024).map_err(|e| e.message)?;
            let val: Value = if raw.is_empty() && method == "GET" {json!({})}
                else {serde_json::from_slice(&raw).map_err(|_| "invalid file request")?};
            if method == "GET" && action == "limits" {
                return Ok(json!({
                    "max_bytes": MAX_TRANSFER_BYTES,
                    "max_items": 500,
                    "chunk_bytes": CHAT_FILE_CHUNK_BYTES,
                }));
            }
            if method == "POST" && action == "read" {
                let fid = val.get("id").and_then(Value::as_str).unwrap_or_default();
                let tok = val.get("token").and_then(Value::as_str).unwrap_or_default();
                let offset = val.get("offset").and_then(Value::as_u64).unwrap_or(0);
                let local = lock(&self.sent_files).get(fid).cloned();
                if let Some((expected_tok, path)) = local
                    && expected_tok == tok
                {
                    let mut f = tokio::fs::File::open(&path).await.map_err(|e| e.to_string())?;
                    let len = f.metadata().await.map_err(|e| e.to_string())?.len();
                    if offset > len {
                        return Err("invalid offset".into());
                    }
                    f.seek(SeekFrom::Start(offset)).await.map_err(|e| e.to_string())?;
                    let want = ((len - offset) as usize).min(CHAT_FILE_CHUNK_BYTES);
                    let mut buf = vec![0u8; want];
                    f.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
                    return Ok(json!({
                        "offset": offset,
                        "data": STANDARD.encode(&buf),
                        "end": offset + (buf.len() as u64) == len,
                    }));
                }
            }
            let mut inbound = self.inbound_files.lock().await;
            if !self.permits("files"){return Err("files disabled".into());}
            match action {
                "begin" => {
                    let fid = val.get("id").and_then(Value::as_str).unwrap_or_default().to_string();
                    let tok = val.get("token").and_then(Value::as_str).unwrap_or_default().to_string();
                    let size = val.get("size").and_then(Value::as_u64).ok_or_else(|| "invalid size".to_string())?;
                    if !valid_hex(&fid,32) || !valid_hex(&tok,64) || size > MAX_TRANSFER_BYTES || inbound.len() >= 500 || inbound.contains_key(&fid) {
                        return Err("invalid file parameters".into());
                    }
                    let fname = sanitize_filename(val.get("filename").and_then(Value::as_str).unwrap_or("attachment"));
                    let (mime, media_kind) = infer_mime_and_kind(&fname, val.get("mimetype").and_then(Value::as_str), None);
                    let reservation = transfers.reserve_download(size).map_err(|e|e.message)?;
                    let local_id = new_transfer_id();
                    let part_path = transfers.root().join(format!("{local_id}.part"));
                    let f = tokio::fs::File::create_new(&part_path).await.map_err(|e| e.to_string())?;
                    drop(f);
                    inbound.insert(
                        fid.clone(),
                        InboundChatFile {
                            local_id: local_id.clone(), reservation:Some(reservation), digest:None,
                            filename: fname.clone(),
                            mime: mime.clone(),
                            size,
                            received: 0,
                            token: tok.clone(),
                            part_path,
                            complete: false,
                            chunks: HashSet::new(),
                            chunk_sizes: BTreeMap::new(),
                            hasher: Sha256::new(),
                            hashed_offset: 0,
                        },
                    );
                    let mut cancelled=transfers.register_cancel(&local_id);
                    let (session,store,key,id)=(Arc::downgrade(&self),transfers.clone(),fid.clone(),local_id.clone());
                    tokio::spawn(async move {
                        if cancelled.changed().await.is_ok() && let Some(session)=session.upgrade(){
                            session.abandon_file(&store,&key,&id).await;
                        }
                    });
                    let pub_json = transfers.upsert(TransferItem {
                        id: local_id.clone(),
                        conversation: self.id.clone(),
                        direction: "download".into(),
                        filename: fname.clone(),
                        mime: mime.clone(),
                        media_kind,
                        size,
                        transferred: 0,
                        speed_bps: 0,
                        status: "receiving".into(),
                        sha256: String::new(),
                        verified: false,
                        from_id: self.id.clone(),
                        from_name: self.server_name.clone(),
                        mine: false,
                        caption: String::new(),
                        duration_ms: None,
                        error: None,
                        at_ms: now_ms(),
                        local_path: None,
                    });
                    (callbacks.on_transfer)(pub_json);
                    Ok(json!({
                        "id": fid, "token": tok, "filename": fname, "mimetype": mime, "size": size, "complete": false
                    }))
                }
                "append" => {
                    let fid = val.get("id").and_then(Value::as_str).unwrap_or_default();
                    let tok = val.get("token").and_then(Value::as_str).unwrap_or_default();
                    let offset = val.get("offset").and_then(Value::as_u64).ok_or_else(|| "missing offset".to_string())?;
                    let b64_str = val.get("data").and_then(Value::as_str).ok_or_else(|| "missing data".to_string())?;
                    let bytes = STANDARD.decode(b64_str).map_err(|_| "invalid base64".to_string())?;
                    let entry = inbound.get_mut(fid).ok_or_else(|| "unknown transfer".to_string())?;
                    let local_id = entry.local_id.clone();
                    if entry.token != tok || entry.complete || offset >= entry.size || !offset.is_multiple_of(CHAT_FILE_CHUNK_BYTES as u64)
                        || bytes.len() as u64 != (entry.size-offset).min(CHAT_FILE_CHUNK_BYTES as u64)
                        || transfers.get(&local_id).is_none_or(|item| item.status != "receiving") {
                        return Err("invalid append".into());
                    }
                    let mut f =
                        tokio::fs::OpenOptions::new().read(true).write(true).open(&entry.part_path).await.map_err(|e| e.to_string())?;
                    f.seek(SeekFrom::Start(offset)).await.map_err(|e| e.to_string())?;
                    if entry.chunks.contains(&offset) {
                        let mut previous=vec![0;bytes.len()];
                        f.read_exact(&mut previous).await.map_err(|e|e.to_string())?;
                        if previous != bytes { return Err("changed duplicate".into()); }
                        return Ok(json!({"offset": offset+bytes.len() as u64}));
                    }
                    f.write_all(&bytes).await.map_err(|e| e.to_string())?;
                    f.flush().await.map_err(|e|e.to_string())?;
                    if entry.chunks.insert(offset) {
                        entry.received += bytes.len() as u64;
                        entry.advance_hash(offset, &bytes).await?;
                    }
                    if let Some(updated) = transfers.update(&local_id, |it| it.transferred = entry.received) {
                        (callbacks.on_transfer)(updated);
                    }
                    Ok(json!({ "offset": offset + bytes.len() as u64 }))
                }
                "finish" => {
                    let fid = val.get("id").and_then(Value::as_str).unwrap_or_default();
                    let tok = val.get("token").and_then(Value::as_str).unwrap_or_default();
                    let expected_sha = val.get("sha256").and_then(Value::as_str).unwrap_or_default().to_ascii_lowercase();
                    let entry = inbound.get_mut(fid).ok_or_else(|| "unknown transfer".to_string())?;
                    let local_id = entry.local_id.clone();
                    if entry.token != tok || entry.received != entry.size || !valid_hex(&expected_sha,64) {
                        return Err("incomplete file".into());
                    }
                    if entry.complete {
                        if entry.digest.as_ref()!=Some(&expected_sha) {return Err("checksum mismatch".into());}
                        return Ok(json!({"id":fid,"token":tok,"filename":entry.filename,"mimetype":entry.mime,"size":entry.size,"complete":true}));
                    }
                    if transfers.get(&local_id).is_none_or(|item| item.status != "receiving") {return Err("cancelled".into());}
                    let actual_sha = entry.finalize_hash().await?;
                    if actual_sha != expected_sha {
                        return Err("checksum mismatch".into());
                    }
                    let final_path = transfers.root().join(format!("{local_id}_{}", entry.filename));
                    tokio::fs::rename(&entry.part_path, &final_path).await.map_err(|e| e.to_string())?;
                    transfers.finish_cancel(&local_id);
                    entry.complete = true;
                    entry.reservation = None;
                    entry.digest = Some(actual_sha.clone());
                    entry.chunks.clear();
                    entry.chunk_sizes.clear();
                    if let Some(updated) = transfers.update(&local_id, |it| {
                        it.transferred = entry.size;
                        it.status = "completed".into();
                        it.sha256 = actual_sha;
                        it.verified = true;
                        it.local_path = Some(final_path);
                    }) {
                        (callbacks.on_transfer)(updated);
                    }
                    Ok(json!({
                        "id": fid, "token": tok, "filename": entry.filename,
                        "mimetype": entry.mime, "size": entry.size, "complete": true
                    }))
                }
                "remove" => {
                    let fid = val.get("id").and_then(Value::as_str).unwrap_or_default();
                    if !inbound.get(fid).is_some_and(|entry| val["token"]==entry.token) { return Err("unknown transfer".into()); }
                    if let Some(entry) = inbound.remove(fid) {
                        transfers.finish_cancel(&entry.local_id);
                        if !entry.complete{transfers.cancel(&entry.local_id);}
                        let _ = tokio::fs::remove_file(&entry.part_path).await;
                    }
                    Ok(json!({}))
                }
                _ => Err("unsupported operation".into()),
            }
        }
        .await;

        let resp_payload = match reply_result {
            Ok(body_val) => json!({
                "request_id": req_id,
                "status_code": 200,
                "headers": { "content-type": "application/json" },
                "body": body_val.to_string(),
                "compressed": false,
            }),
            Err(err) => json!({
                "request_id": req_id,
                "status_code": 400,
                "headers": { "content-type": "text/plain" },
                "body": err,
                "compressed": false,
            }),
        };
        let resp_msg = self.build_message("http_response", None, resp_payload);
        let _ = self.send_message(&resp_msg).await;
    }
}

type ProxyBody = BoxBody<Bytes, Infallible>;

fn plain_proxy_response(status: StatusCode, content_type: &str, text: impl Into<Bytes>) -> Response<ProxyBody> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(text.into()).boxed())
        .unwrap_or_default()
}

fn is_loopback_proxy_host(req: &Request<Incoming>, token: &str) -> bool {
    let Some(raw) = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return true;
    };
    let host = raw.trim();
    if host.is_empty() {
        return true;
    }
    let name = if host.starts_with('[') {
        host.split(']').next().map(|s| format!("{s}]")).unwrap_or_default()
    } else {
        match host.rsplit_once(':') {
            Some((n, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => n.to_string(),
            _ => host.to_string(),
        }
    };
    name.eq_ignore_ascii_case(&format!("{}.localhost", cookies::namespace(token)))
        || matches!(name.to_ascii_lowercase().as_str(), "127.0.0.1" | "localhost" | "[::1]")
}

fn rewrite_loopback_redirect(value: &str, proxy_host: &str) -> String {
    if proxy_host.is_empty() {
        return value.to_string();
    }
    for prefix in ["http://127.0.0.1:", "http://localhost:", "http://[::1]:"] {
        if let Some(rest) = value.strip_prefix(prefix) {
            if let Some(slash) = rest.find('/') {
                let port_part = &rest[..slash];
                if !port_part.is_empty() && port_part.bytes().all(|b| b.is_ascii_digit()) {
                    return format!("http://{proxy_host}{}", &rest[slash..]);
                }
            } else if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                return format!("http://{proxy_host}/");
            }
        }
    }
    value.to_string()
}

fn proxy_signin_html(server_name: &str) -> String {
    let safe_name = server_name.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light dark"><title>Open {safe_name} · AutoYou Connect</title>
<style>:root{{color-scheme:light dark;--bg:#f5f5f7;--card:#fff;--fg:#1d1d1f;--muted:#636366;--bd:#d8d8dc;--ac:#006ad4;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}
@media(prefers-color-scheme:dark){{:root{{--bg:#1c1c1e;--card:#2c2c2e;--fg:#f5f5f7;--muted:#aeaeb2;--bd:#48484a;--ac:#64a9ff}}}}
body{{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--fg);padding:20px}}
main{{width:min(100%,420px);background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:24px}}
h1{{margin:0 0 8px;font-size:20px}}p{{margin:0 0 16px;color:var(--muted);font-size:14px;line-height:1.5}}
label{{display:block;font-size:13px;font-weight:600;margin-bottom:6px}}
input{{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid var(--bd);border-radius:10px;background:var(--bg);color:var(--fg);font:inherit}}
button{{margin-top:12px;width:100%;padding:10px 14px;border:0;border-radius:10px;background:var(--ac);color:#fff;font:inherit;font-weight:600;cursor:pointer}}
</style></head><body><main><h1>Open {safe_name}</h1>
<p>Paste the access key to open this page. To get the key, open AutoYou Connect, find {safe_name} under Ready to open on the Home page and select Copy access key.</p>
<form id="f"><label for="k">Access key</label><input id="k" type="password" autocomplete="off" required placeholder="Paste access key">
<button type="submit">Open</button></form>
<script>document.getElementById("f").addEventListener("submit",function(e){{e.preventDefault();var k=document.getElementById("k").value.trim();if(!k)return;var u=new URL(location.href);u.searchParams.set("autoyou_token",k);location.replace(u.toString());}});</script>
</main></body></html>"#
    )
}

fn token_matches(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn check_proxy_auth(req: &Request<Incoming>, expected: &str) -> (bool, Option<String>) {
    if let Some(q) = req.uri().query() {
        for pair in q.split('&') {
            if let Some(val) = pair.strip_prefix("autoyou_token=")
                && token_matches(val.trim(), expected)
            {
                let remaining: Vec<&str> = q.split('&').filter(|p| !p.starts_with("autoyou_token=")).collect();
                let clean_path = if remaining.is_empty() {
                    req.uri().path().to_string()
                } else {
                    format!("{}?{}", req.uri().path(), remaining.join("&"))
                };
                return (true, Some(clean_path));
            }
        }
    }
    if let Some(hdr) = req.headers().get("x-autoyou-proxy-token").and_then(|v| v.to_str().ok())
        && token_matches(hdr.trim(), expected)
    {
        return (true, None);
    }
    if let Some(auth) = req.headers().get(header::AUTHORIZATION).and_then(|v| v.to_str().ok())
        && let Some(bearer) = auth.strip_prefix("Bearer ").or_else(|| auth.strip_prefix("bearer "))
        && token_matches(bearer.trim(), expected)
    {
        return (true, None);
    }
    if let Some(cookies) = req.headers().get(header::COOKIE).and_then(|v| v.to_str().ok()) {
        for cookie in cookies.split(';') {
            if let Some(val) = cookie.trim().strip_prefix("ayc_proxy_token=")
                && token_matches(val.trim(), expected)
            {
                return (true, None);
            }
        }
    }
    (false, None)
}

fn is_websocket_upgrade(req: &Request<Incoming>) -> bool {
    req.method() == Method::GET
        && req
            .headers()
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"))
        && req.headers().contains_key("sec-websocket-key")
}

fn ws_accept_key(client_key: &str) -> String {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY);
    ctx.update(client_key.trim().as_bytes());
    ctx.update(WS_ACCEPT_GUID);
    STANDARD.encode(ctx.finish().as_ref())
}

fn decode_ws_data_payload(payload: &Value) -> (bool, Vec<u8>) {
    let opcode = payload.get("opcode").and_then(Value::as_str).unwrap_or_default().to_ascii_lowercase();
    let is_binary = payload.get("binary").and_then(Value::as_bool) == Some(true)
        || opcode == "binary"
        || payload.get("data_b64").and_then(Value::as_str).is_some();
    if is_binary {
        if let Some(b64_str) = payload.get("data_b64").and_then(Value::as_str) {
            return (true, STANDARD.decode(b64_str).unwrap_or_default());
        }
        if let Some(legacy) = payload.get("data").and_then(Value::as_str) {
            if let Some(raw) = legacy.strip_prefix("base64:") {
                return (true, STANDARD.decode(raw).unwrap_or_default());
            }
            return (true, legacy.as_bytes().to_vec());
        }
        return (true, Vec::new());
    }
    let text = payload.get("data").and_then(Value::as_str).unwrap_or_default();
    (false, text.as_bytes().to_vec())
}

async fn read_ws_frame<R: tokio::io::AsyncRead + Unpin>(reader: &mut R) -> std::io::Result<Option<(bool, u8, Vec<u8>)>> {
    let mut hdr = [0u8; 2];
    match reader.read_exact(&mut hdr).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let fin = (hdr[0] & 0x80) != 0;
    let opcode = hdr[0] & 0x0F;
    let masked = (hdr[1] & 0x80) != 0;
    let len_code = (hdr[1] & 0x7F) as u64;
    let payload_len = match len_code {
        0..=125 => len_code,
        126 => {
            let mut ext = [0u8; 2];
            reader.read_exact(&mut ext).await?;
            u16::from_be_bytes(ext) as u64
        }
        _ => {
            let mut ext = [0u8; 8];
            reader.read_exact(&mut ext).await?;
            u64::from_be_bytes(ext)
        }
    };
    if payload_len > 16 * 1024 * 1024 {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "ws frame too large"));
    }
    let mask = if masked {
        let mut m = [0u8; 4];
        reader.read_exact(&mut m).await?;
        Some(m)
    } else {
        None
    };
    let mut payload = vec![0u8; payload_len as usize];
    if !payload.is_empty() {
        reader.read_exact(&mut payload).await?;
    }
    if let Some(m) = mask {
        for (idx, byte) in payload.iter_mut().enumerate() {
            *byte ^= m[idx & 3];
        }
    }
    Ok(Some((fin, opcode, payload)))
}

async fn write_ws_frame<W: tokio::io::AsyncWrite + Unpin>(writer: &mut W, opcode: u8, payload: &[u8]) -> std::io::Result<()> {
    let mut header = Vec::with_capacity(10);
    header.push(0x80 | (opcode & 0x0F));
    let len = payload.len();
    if len <= 125 {
        header.push(len as u8);
    } else if len <= 65_535 {
        header.push(126);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    writer.write_all(&header).await?;
    if !payload.is_empty() {
        writer.write_all(payload).await?;
    }
    writer.flush().await
}

async fn handle_proxy_websocket(session: Arc<ServerSession>, token: &str, req: Request<Incoming>) -> Response<ProxyBody> {
    let ws_key = req.headers().get("sec-websocket-key").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let target_url = req.uri().path_and_query().map(|pq| pq.as_str().to_string()).unwrap_or_else(|| "/".into());
    let req_id = session.next_message_id("ws");
    let mut headers_map = Map::new();
    headers_map.insert("X-Request-ID".into(), json!(req_id));
    headers_map.insert("Upgrade".into(), json!("websocket"));
    headers_map.insert("Connection".into(), json!("Upgrade"));
    if let Some(proto) = req.headers().get("sec-websocket-protocol").and_then(|v| v.to_str().ok()) {
        headers_map.insert("Sec-WebSocket-Protocol".into(), json!(proto));
    }
    if let Some(filtered) =
        req.headers().get(header::COOKIE).and_then(|v| v.to_str().ok()).and_then(|v| cookies::to_server(token, v))
    {
        headers_map.insert("Cookie".into(), json!(filtered));
    }

    let (ws_tx, mut ws_rx) = mpsc::unbounded_channel();
    lock(&session.ws_waiters).insert(req_id.clone(), ws_tx);

    let msg = session.build_message(
        "http_request",
        Some(req_id.clone()),
        json!({
            "request_id": req_id,
            "method": "GET",
            "url": target_url,
            "headers": headers_map,
            "body": "",
            "compressed": false,
            "sse": false,
            "binary_http": 1,
        }),
    );
    if session.send_message(&msg).await.is_err() {
        lock(&session.ws_waiters).remove(&req_id);
        return plain_proxy_response(StatusCode::BAD_GATEWAY, "text/plain", PAGE_STOPPED);
    }

    let accepted_subprotocol = match tokio::time::timeout(Duration::from_secs(30), ws_rx.recv()).await {
        Ok(Some(WsEvent::Open { ok: true, subprotocol })) => subprotocol,
        _ => {
            lock(&session.ws_waiters).remove(&req_id);
            return plain_proxy_response(StatusCode::BAD_GATEWAY, "text/plain", PAGE_STOPPED);
        }
    };

    let accept = ws_accept_key(&ws_key);
    let mut builder = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "websocket")
        .header(header::CONNECTION, "Upgrade")
        .header("sec-websocket-accept", accept);
    if let Some(proto) = accepted_subprotocol {
        builder = builder.header("sec-websocket-protocol", proto);
    }

    let upgrade_future = hyper::upgrade::on(req);
    let ws_session = session.clone();
    let ws_req_id = req_id.clone();
    tokio::spawn(async move {
        let Ok(upgraded) = upgrade_future.await else {
            lock(&ws_session.ws_waiters).remove(&ws_req_id);
            let close_msg = ws_session.build_message(
                "http_ws_close",
                None,
                json!({ "request_id": ws_req_id, "code": 1001, "reason": "upgrade failed" }),
            );
            let _ = ws_session.send_message(&close_msg).await;
            return;
        };
        let io = TokioIo::new(upgraded);
        let (mut reader, mut writer) = tokio::io::split(io);
        let mut frag_opcode: Option<u8> = None;
        let mut frag_buf: Vec<u8> = Vec::new();
        let mut sent_close = false;

        loop {
            tokio::select! {
                inbound = ws_rx.recv() => {
                    match inbound {
                        Some(WsEvent::Data { is_binary, bytes }) => {
                            let op = if is_binary { 2 } else { 1 };
                            if write_ws_frame(&mut writer, op, &bytes).await.is_err() {
                                break;
                            }
                        }
                        Some(WsEvent::Close { code, reason }) => {
                            let mut payload = Vec::with_capacity(2 + reason.len());
                            payload.extend_from_slice(&code.to_be_bytes());
                            payload.extend_from_slice(reason.as_bytes());
                            let _ = write_ws_frame(&mut writer, 8, &payload).await;
                            sent_close = true;
                            break;
                        }
                        Some(WsEvent::Open { .. }) => {}
                        None => break,
                    }
                }
                frame = read_ws_frame(&mut reader) => {
                    match frame {
                        Ok(Some((fin, opcode, payload))) => {
                            match opcode {
                                0 => {
                                    if let Some(op) = frag_opcode {
                                        frag_buf.extend_from_slice(&payload);
                                        if frag_buf.len() > 16 * 1024 * 1024 {
                                            break;
                                        }
                                        if fin {
                                            let assembled = std::mem::take(&mut frag_buf);
                                            frag_opcode = None;
                                            let data_msg = build_ws_outbound_msg(&ws_session, &ws_req_id, op == 2, &assembled);
                                            if ws_session.send_message(&data_msg).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                                1 | 2 => {
                                    if fin {
                                        let data_msg = build_ws_outbound_msg(&ws_session, &ws_req_id, opcode == 2, &payload);
                                        if ws_session.send_message(&data_msg).await.is_err() {
                                            break;
                                        }
                                    } else {
                                        frag_opcode = Some(opcode);
                                        frag_buf = payload;
                                    }
                                }
                                8 => {
                                    let (code, reason) = if payload.len() >= 2 {
                                        let code = u16::from_be_bytes([payload[0], payload[1]]);
                                        let reason = String::from_utf8_lossy(&payload[2..]).into_owned();
                                        (code, reason)
                                    } else {
                                        (1000, String::new())
                                    };
                                    let close_msg = ws_session.build_message(
                                        "http_ws_close",
                                        None,
                                        json!({ "request_id": ws_req_id, "code": code, "reason": reason }),
                                    );
                                    let _ = ws_session.send_message(&close_msg).await;
                                    let _ = write_ws_frame(&mut writer, 8, &payload).await;
                                    sent_close = true;
                                    break;
                                }
                                9 => {
                                    if write_ws_frame(&mut writer, 10, &payload).await.is_err() {
                                        break;
                                    }
                                }
                                10 => {}
                                _ => break,
                            }
                        }
                        Ok(None) | Err(_) => break,
                    }
                }
            }
        }
        lock(&ws_session.ws_waiters).remove(&ws_req_id);
        if !sent_close && !ws_session.is_closed() {
            let close_msg = ws_session.build_message(
                "http_ws_close",
                None,
                json!({ "request_id": ws_req_id, "code": 1000, "reason": "Closed" }),
            );
            let _ = ws_session.send_message(&close_msg).await;
        }
    });

    builder.body(Full::new(Bytes::new()).boxed()).unwrap_or_default()
}

fn build_ws_outbound_msg(session: &ServerSession, req_id: &str, is_binary: bool, bytes: &[u8]) -> Value {
    if is_binary {
        let encoded = STANDARD.encode(bytes);
        session.build_message(
            "http_ws_data",
            None,
            json!({
                "request_id": req_id,
                "opcode": "binary",
                "binary": true,
                "data_b64": encoded,
                "data": format!("base64:{encoded}"),
            }),
        )
    } else {
        session.build_message(
            "http_ws_data",
            None,
            json!({
                "request_id": req_id,
                "opcode": "text",
                "binary": false,
                "data": String::from_utf8_lossy(bytes),
            }),
        )
    }
}

struct StreamCleanupGuard {
    session: std::sync::Weak<ServerSession>,
    req_id: String,
    finished: bool,
}

impl StreamCleanupGuard {
    fn mark_finished(&mut self) {
        self.finished = true;
    }
}

impl Drop for StreamCleanupGuard {
    fn drop(&mut self) {
        if let Some(session) = self.session.upgrade() {
            lock(&session.stream_waiters).remove(&self.req_id);
            lock(&session.binary_seqs).remove(&self.req_id);
            if !self.finished && !session.is_closed() {
                let cancel = session.build_message(
                    "http_request_cancel",
                    None,
                    json!({ "request_id": self.req_id, "reason": "Browser closed request" }),
                );
                tokio::spawn(async move {
                    let _ = session.send_message(&cancel).await;
                });
            }
        }
    }
}

async fn handle_proxy_http(session: Arc<ServerSession>, token: &str, req: Request<Incoming>) -> Response<ProxyBody> {
    if !is_loopback_proxy_host(&req, token) {
        return plain_proxy_response(
            StatusCode::MISDIRECTED_REQUEST,
            "text/plain",
            "This page only opens on this computer. Open it from AutoYou Connect.",
        );
    }
    if req.method() == Method::GET && req.uri().path() == "/proxy/health" {
        return plain_proxy_response(
            StatusCode::OK,
            "application/json",
            json!({"status": "ok", "connected": !session.is_closed(), "server": session.server_name, "websocket": true})
                .to_string(),
        );
    }
    let (authed, redirect_clean) = check_proxy_auth(&req, token);
    if !authed {
        if req.method() == Method::OPTIONS {
            return plain_proxy_response(StatusCode::NO_CONTENT, "text/plain", Bytes::new());
        }
        let accepts_html =
            req.headers().get(header::ACCEPT).and_then(|v| v.to_str().ok()).is_some_and(|a| a.contains("text/html"));
        if accepts_html && req.method() == Method::GET {
            return Response::builder()
                .status(StatusCode::UNAUTHORIZED)
                .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
                .header(header::CACHE_CONTROL, "no-store")
                .header("referrer-policy", "no-referrer")
                .body(Full::new(Bytes::from(proxy_signin_html(&session.server_name))).boxed())
                .unwrap_or_default();
        }
        return Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::WWW_AUTHENTICATE, "Bearer realm=\"autoyou-connect-sctp-proxy\"")
            .body(
                Full::new(Bytes::from(
                    r#"{"error":"missing_or_invalid_proxy_token","message":"Open this page from AutoYou Connect. Another program on this computer needs the access key you can copy there."}"#,
                ))
                .boxed(),
            )
            .unwrap_or_default();
    }
    if is_websocket_upgrade(&req) {
        return handle_proxy_websocket(session, token, req).await;
    }
    // Exchange `?autoyou_token=...` for an HttpOnly loopback session cookie so subresources load cleanly.
    if let Some(clean_uri) = redirect_clean
        && req.method() == Method::GET
    {
        return Response::builder()
            .status(StatusCode::SEE_OTHER)
            .header(header::LOCATION, clean_uri)
            .header(header::SET_COOKIE, format!("ayc_proxy_token={token}; Path=/; HttpOnly; SameSite=Lax"))
            .header(header::CACHE_CONTROL, "no-store")
            .body(Full::new(Bytes::new()).boxed())
            .unwrap_or_default();
    }

    let proxy_host = req.headers().get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let method = req.method().as_str().to_string();
    let target_url = req.uri().path_and_query().map(|pq| pq.as_str().to_string()).unwrap_or_else(|| "/".into());
    let accept = req.headers().get(header::ACCEPT).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    let is_sse = accept.contains("text/event-stream");

    let mut headers_map = Map::new();
    for (name, val) in req.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if matches!(lower.as_str(), "x-autoyou-proxy-token" | "host" | "connection" | "keep-alive") {
            continue;
        }
        if lower == "authorization" && val.to_str().is_ok_and(|v| v.split_ascii_whitespace().last() == Some(token)) {
            continue;
        }
        if lower == "cookie"
            && let Ok(c_str) = val.to_str()
        {
            if let Some(filtered) = cookies::to_server(token, c_str) {
                headers_map.insert(name.as_str().to_string(), json!(filtered));
            }
            continue;
        }
        if let Ok(v_str) = val.to_str() {
            headers_map.insert(name.as_str().to_string(), json!(v_str));
        }
    }

    let body_bytes = match http_body_util::Limited::new(req.into_body(), 32 * 1024 * 1024).collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => {
            return plain_proxy_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "text/plain",
                "That is larger than 32 MB, the most you can send from this page. Send it as a file in AutoYou Connect.",
            );
        }
    };
    let (body_val, body_base64, compressed) = if body_bytes.is_empty() {
        (Value::Null, false, false)
    } else if body_bytes.len() > 1024 {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        if encoder.write_all(&body_bytes).is_ok()
            && let Ok(gz) = encoder.finish()
        {
            (Value::String(STANDARD.encode(&gz)), true, true)
        } else {
            (Value::String(STANDARD.encode(&body_bytes)), true, false)
        }
    } else {
        (Value::String(STANDARD.encode(&body_bytes)), true, false)
    };

    let req_id = session.next_message_id("http");
    headers_map.insert("X-Request-ID".into(), json!(req_id));
    let (stream_tx, mut stream_rx) = mpsc::unbounded_channel();
    lock(&session.stream_waiters).insert(req_id.clone(), stream_tx);

    let msg = session.build_message(
        "http_request",
        Some(req_id.clone()),
        json!({
            "request_id": req_id,
            "method": method,
            "url": target_url,
            "headers": headers_map,
            "body": body_val,
            "body_base64": body_base64,
            "compressed": compressed,
            "sse": is_sse,
            "binary_http": 1,
        }),
    );
    if let Err(error) = session.send_message(&msg).await {
        lock(&session.stream_waiters).remove(&req_id);
        tracing::debug!(%error, "page request not sent");
        let page = if session.is_closed() { PAGE_LOST } else { PAGE_STOPPED };
        return plain_proxy_response(StatusCode::BAD_GATEWAY, "text/plain", page);
    }

    let timeout_dur = Duration::from_secs(900);
    let first = match tokio::time::timeout(timeout_dur, stream_rx.recv()).await {
        Ok(Some(item)) => item,
        _ => {
            lock(&session.stream_waiters).remove(&req_id);
            lock(&session.binary_seqs).remove(&req_id);
            let cancel = session.build_message(
                "http_request_cancel",
                None,
                json!({ "request_id": req_id, "reason": "Proxy response timeout" }),
            );
            let _ = session.send_message(&cancel).await;
            return plain_proxy_response(StatusCode::GATEWAY_TIMEOUT, "text/plain", PAGE_SLOW);
        }
    };

    match first {
        StreamItem::Start { status, headers, decoded_body } => {
            let mut builder = Response::builder().status(StatusCode::from_u16(status).unwrap_or(StatusCode::OK));
            for (k, v) in headers {
                let lower = k.to_ascii_lowercase();
                if matches!(lower.as_str(), "transfer-encoding" | "connection" | "keep-alive" | "content-transfer-encoding") {
                    continue;
                }
                if decoded_body && matches!(lower.as_str(), "content-encoding" | "content-length") {
                    continue;
                }
                let final_val = if lower == "set-cookie" {
                    let Some(cookie) = cookies::from_server(token, &v) else {
                        continue;
                    };
                    cookie
                } else if matches!(lower.as_str(), "location" | "content-location") {
                    rewrite_loopback_redirect(&v, &proxy_host)
                } else {
                    v
                };
                builder = builder.header(k, final_val);
            }
            let guard = StreamCleanupGuard { session: Arc::downgrade(&session), req_id, finished: false };
            let body_stream = futures_util::stream::unfold((stream_rx, guard), |(mut rx, mut guard)| async move {
                match rx.recv().await {
                    Some(StreamItem::Data(bytes)) => Some((Ok::<_, Infallible>(HttpFrame::data(bytes)), (rx, guard))),
                    Some(StreamItem::End | StreamItem::Error(_) | StreamItem::Start { .. }) | None => {
                        guard.mark_finished();
                        None
                    }
                }
            });
            builder.body(StreamBody::new(body_stream).boxed()).unwrap_or_default()
        }
        StreamItem::Error(reason) => {
            lock(&session.stream_waiters).remove(&req_id);
            lock(&session.binary_seqs).remove(&req_id);
            tracing::debug!(%reason, "page stopped before it started");
            let page = if session.is_closed() { PAGE_LOST } else { PAGE_STOPPED };
            plain_proxy_response(StatusCode::BAD_GATEWAY, "text/plain", page)
        }
        _ => {
            lock(&session.stream_waiters).remove(&req_id);
            lock(&session.binary_seqs).remove(&req_id);
            plain_proxy_response(StatusCode::BAD_GATEWAY, "text/plain", PAGE_STOPPED)
        }
    }
}

fn extract_response_headers(payload: &Value) -> Vec<(String, String)> {
    if let Some(raw) = payload.get("raw_headers").and_then(Value::as_array) {
        let mut out = Vec::new();
        for pair in raw {
            if let Some(arr) = pair.as_array()
                && arr.len() == 2
                && let (Some(k), Some(v)) = (arr[0].as_str(), arr[1].as_str())
            {
                out.push((k.to_string(), v.to_string()));
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    let mut out = Vec::new();
    if let Some(obj) = payload.get("headers").and_then(Value::as_object) {
        for (k, v) in obj {
            if let Some(s) = v.as_str() {
                out.push((k.clone(), s.to_string()));
            }
        }
    }
    out
}

pub fn parse_ice_servers(val: Option<&Value>) -> Vec<IceServerSpec> {
    let Some(arr) = val.and_then(Value::as_array) else { return Vec::new() };
    let mut out = Vec::new();
    for item in arr {
        if let Some(s) = item.as_str() {
            out.push(IceServerSpec { urls: vec![s.to_string()], username: String::new(), credential: String::new() });
        } else if let Some(obj) = item.as_object() {
            let urls: Vec<String> = match obj.get("urls") {
                Some(Value::String(s)) => vec![s.clone()],
                Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).map(str::to_string).collect(),
                _ => Vec::new(),
            };
            if !urls.is_empty() {
                out.push(IceServerSpec {
                    urls,
                    username: obj.get("username").and_then(Value::as_str).unwrap_or_default().to_string(),
                    credential: obj.get("credential").and_then(Value::as_str).unwrap_or_default().to_string(),
                });
            }
        }
    }
    out
}

pub(crate) fn build_agents_reply(payload: &Value) -> Option<Value> {
    let request_id = payload.get("request_id").and_then(Value::as_str).unwrap_or_default().trim();
    if request_id.is_empty() || request_id.len() > 128 {
        return None;
    }
    let op = payload.get("op").and_then(Value::as_str).unwrap_or_default();
    if op == "catalog" {
        let kind = payload.get("kind").and_then(Value::as_str).unwrap_or_default();
        if kind.is_empty() {
            return Some(json!({
                "event": "agents_reply",
                "request_id": request_id,
                "ok": true,
                "result": { "kinds": [] },
            }));
        }
        let offset = payload.get("offset").and_then(Value::as_u64).unwrap_or(0);
        return Some(json!({
            "event": "agents_reply",
            "request_id": request_id,
            "ok": true,
            "result": {
                "items": [],
                "next_offset": offset,
                "has_more": false,
            },
        }));
    }
    Some(json!({
        "event": "agents_reply",
        "request_id": request_id,
        "ok": false,
        "error": "This device has not shared any agents.",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::Aes128;
    use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};

    #[test]
    fn local_server_addresses_do_not_restrict_ice_to_the_signaling_socket() {
        let helper = || IceServerSpec {
            urls: vec!["stun:stun.example.org:3478".into()],
            username: String::new(),
            credential: String::new(),
        };
        for host in ["127.0.0.1", "127.0.0.2", "LOCALHOST", "::1"] {
            let cfg = server_rtc_config(host, vec![helper()]);
            assert_eq!(cfg.udp_addrs, ["0.0.0.0:0"]);
            assert!(cfg.ice_servers.is_empty());
        }
        assert_eq!(server_rtc_config("server.example.org", vec![helper()]).ice_servers.len(), 1);
    }

    #[tokio::test]
    async fn silent_peer_times_out_even_when_its_transport_stays_open() {
        let config = RtcPeerConfig::loopback();
        let (local, offer) = RtcPeer::create_offer(&config, &[DataChannelSpec::reliable("chat")]).await.unwrap();
        let (remote, answer) = RtcPeer::accept_offer(&config, &offer).await.unwrap();
        local.accept_answer(&answer).await.unwrap();
        let channel = local.channel_by_label("chat").await.unwrap();
        channel.wait_open().await.unwrap();
        let remote_channel = remote.next_incoming_channel().await.unwrap();
        remote_channel.wait_open().await.unwrap();
        let (closed_tx, closed_rx) = oneshot::channel();
        let closed_tx = Arc::new(Mutex::new(Some(closed_tx)));
        let count = Arc::new(AtomicU64::new(0));
        let closed_count = count.clone();
        let callbacks = Arc::new(ServerCallbacks {
            local_scopes: vec!["chat".into(), "files".into()],
            on_chat: Box::new(|_, _, _| {}),
            on_call: Box::new(|_| {}),
            on_rtt: Box::new(|_| {}),
            on_transfer: Box::new(|_| {}),
            on_closed: Box::new(move |reason| {
                closed_count.fetch_add(1, Ordering::SeqCst);
                if let Some(tx) = lock(&closed_tx).take() {
                    let _ = tx.send(reason);
                }
            }),
            on_http_request: None,
            on_pap_event: None,
            on_peer_control: None,
        });
        let root = std::env::var_os("AUTOYOU_TEST_ROOT")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("ayc-silent-peer-{}", new_transfer_id()));
        let session = ServerSession::from_established_channel(
            "server:synthetic".into(),
            "Synthetic peer".into(),
            String::new(),
            "synthetic-session".into(),
            "peer_link".into(),
            Arc::new(local),
            channel,
            Arc::new(TransferStore::open(&root)),
            callbacks,
        )
        .await
        .unwrap();
        tokio::task::yield_now().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(!session.is_closed());
        tokio::time::advance(Duration::from_secs(2)).await;
        let reason = tokio::time::timeout(Duration::from_secs(1), closed_rx).await.unwrap().unwrap();
        assert!(reason.contains("stopped responding"));
        assert!(session.is_closed());
        assert!(session.rtt_ms().is_none());
        assert_eq!(count.load(Ordering::SeqCst), 1);
        session.close("again");
        assert_eq!(count.load(Ordering::SeqCst), 1);
        remote.close();
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn inline_media_uses_local_ids_and_rejects_partial_data() {
        let root = std::env::temp_dir().join(format!("autoyou-chat-{}", new_transfer_id()));
        let store = TransferStore::open(&root);
        let mut attachment = json!({
            "id": "remote-id", "filename": "notes.md", "mimetype": "text/markdown",
            "data": "data:text/markdown;base64,IyBIaQ==", "size_bytes": 4
        });
        let saved = store_inline_attachment(&store, "example", &attachment, "Assistant").await.unwrap();
        let id = saved["id"].as_str().unwrap();
        assert_ne!(id, "remote-id");
        let item = store.get(id).unwrap();
        assert_eq!(item.filename, "notes.md");
        assert_eq!(item.size, 4);
        assert_eq!(tokio::fs::read(item.local_path.unwrap()).await.unwrap(), b"# Hi");
        attachment["size_bytes"] = json!(8);
        assert!(store_inline_attachment(&store, "example", &attachment, "Assistant").await.is_err());
        attachment["data"] = json!("malformed!");
        assert!(store_inline_attachment(&store, "example", &attachment, "Assistant").await.is_err());
        assert_eq!(store.list(None).len(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    fn test_fernet_encrypt(plaintext: &str, password: &str, salt: &[u8; 16], iv: &[u8; 16]) -> String {
        let derived = derive_pbkdf2(password.as_bytes(), salt);
        let cipher = Aes128::new_from_slice(&derived[16..32]).unwrap();
        let mut padded = plaintext.as_bytes().to_vec();
        let pad = 16 - (padded.len() % 16);
        padded.extend(std::iter::repeat_n(pad as u8, pad));
        let mut prev = *iv;
        for chunk in padded.chunks_mut(16) {
            for (b, p) in chunk.iter_mut().zip(prev.iter()) {
                *b ^= *p;
            }
            let block = GenericArray::from_mut_slice(chunk);
            cipher.encrypt_block(block);
            prev.copy_from_slice(chunk);
        }
        let mut token = Vec::new();
        token.push(0x80);
        token.extend_from_slice(&1_700_000_000u64.to_be_bytes());
        token.extend_from_slice(iv);
        token.extend_from_slice(&padded);
        let sign_key = hmac::Key::new(hmac::HMAC_SHA256, &derived[..16]);
        let tag = hmac::sign(&sign_key, &token);
        token.extend_from_slice(tag.as_ref());
        let mut outer = salt.to_vec();
        outer.extend_from_slice(&token);
        URL_SAFE_NO_PAD.encode(&outer)
    }

    #[test]
    fn fernet_otp_round_trips_and_rejects_wrong_password() {
        let json_plain = r#"{"otp":"SYNTH999","url":"https://127.0.0.1:8443"}"#;
        let enc = test_fernet_encrypt(json_plain, "synthetic-server-pw", &[7u8; 16], &[9u8; 16]);
        let (url, otp) = resolve_server_credentials(&format!("/otp {enc}"), "synthetic-server-pw", "").unwrap();
        assert_eq!(url, "https://127.0.0.1:8443");
        assert_eq!(otp, "SYNTH999");
        assert!(resolve_server_credentials(&format!("/otp {enc}"), "wrong-pw", "").is_err());
    }

    #[test]
    fn chunk_reassembler_verifies_sha256_and_dedupes() {
        let mut r = ChunkReassembler::default();
        let original = json!({"header":{"message_id":"m-1","message_type":"chat","timestamp":1.0},"payload":{"message":"hi"}});
        let bytes = serde_json::to_vec(&original).unwrap();
        let sum = hex_encode(&Sha256::digest(&bytes));
        let mid = bytes.len() / 2;
        let c0 = ChunkInfo {
            chunk_id: "c1".into(),
            total_chunks: 2,
            chunk_index: 0,
            chunk_size: mid,
            total_size: bytes.len(),
            checksum: sum.clone(),
        };
        let c1 = ChunkInfo {
            chunk_id: "c1".into(),
            total_chunks: 2,
            chunk_index: 1,
            chunk_size: bytes.len() - mid,
            total_size: bytes.len(),
            checksum: sum,
        };
        assert!(r.add_chunk(c0, &STANDARD.encode(&bytes[..mid])).unwrap().is_none());
        let out = r.add_chunk(c1.clone(), &STANDARD.encode(&bytes[mid..])).unwrap().unwrap();
        assert_eq!(out["payload"]["message"], "hi");
    }

    #[test]
    fn ayb1_frame_decodes_cleanly() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"AYB1");
        buf.push(AYB1_RESPONSE_BODY);
        buf.push(6);
        buf.extend_from_slice(&3u32.to_be_bytes());
        buf.extend_from_slice(b"req-42");
        buf.extend_from_slice(b"payload-bytes");
        let (kind, id, seq, body) = decode_ayb1_frame(&buf).unwrap();
        assert_eq!(kind, AYB1_RESPONSE_BODY);
        assert_eq!(id, "req-42");
        assert_eq!(seq, 3);
        assert_eq!(&body[..], b"payload-bytes");
    }

    #[test]
    fn ws_accept_matches_rfc6455_test_vector_and_redirects_rewrite_loopback() {
        // RFC 6455 Section 1.3 canonical test vector
        assert_eq!(ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
        assert_eq!(
            rewrite_loopback_redirect("http://127.0.0.1:8067/agent/page/#item-7", "127.0.0.1:54321"),
            "http://127.0.0.1:54321/agent/page/#item-7"
        );
        assert_eq!(
            rewrite_loopback_redirect("http://localhost:8001/login?next=1", "127.0.0.1:54321"),
            "http://127.0.0.1:54321/login?next=1"
        );
        assert_eq!(rewrite_loopback_redirect("https://example.test/out", "127.0.0.1:54321"), "https://example.test/out");
        assert_eq!(finish_rpc_timeout_secs(MAX_TRANSFER_BYTES), 440);
    }

    #[tokio::test]
    async fn inbound_chat_file_hashes_out_of_order_chunks_incrementally() {
        let root = std::env::temp_dir().join(format!("autoyou-inc-{}", new_transfer_id()));
        std::fs::create_dir_all(&root).unwrap();
        let part_path = root.join("inc.part");
        let c0 = vec![0x11u8; CHAT_FILE_CHUNK_BYTES];
        let c1 = vec![0x22u8; CHAT_FILE_CHUNK_BYTES];
        let c2 = b"synthetic-connect-tail".to_vec();
        let mut full = Vec::new();
        full.extend_from_slice(&c0);
        full.extend_from_slice(&c1);
        full.extend_from_slice(&c2);
        let expected = hex_encode(&Sha256::digest(&full));

        let mut f = tokio::fs::File::create(&part_path).await.unwrap();
        f.seek(SeekFrom::Start(CHAT_FILE_CHUNK_BYTES as u64)).await.unwrap();
        f.write_all(&c1).await.unwrap();
        f.seek(SeekFrom::Start((2 * CHAT_FILE_CHUNK_BYTES) as u64)).await.unwrap();
        f.write_all(&c2).await.unwrap();
        f.seek(SeekFrom::Start(0)).await.unwrap();
        f.write_all(&c0).await.unwrap();
        drop(f);

        let mut entry = InboundChatFile {
            local_id: new_transfer_id(),
            reservation: None,
            digest: None,
            filename: "inc.bin".into(),
            mime: "application/octet-stream".into(),
            size: full.len() as u64,
            received: full.len() as u64,
            token: "tok".into(),
            part_path: part_path.clone(),
            complete: false,
            chunks: HashSet::new(),
            chunk_sizes: BTreeMap::new(),
            hasher: Sha256::new(),
            hashed_offset: 0,
        };
        entry.advance_hash(CHAT_FILE_CHUNK_BYTES as u64, &c1).await.unwrap();
        assert_eq!(entry.hashed_offset, 0);
        entry.advance_hash((2 * CHAT_FILE_CHUNK_BYTES) as u64, &c2).await.unwrap();
        assert_eq!(entry.hashed_offset, 0);
        entry.advance_hash(0, &c0).await.unwrap();
        // Gap closed at offset 0 -> all bytes hashed before finish!
        assert_eq!(entry.hashed_offset, full.len() as u64);
        assert_eq!(entry.finalize_hash().await.unwrap(), expected);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn agents_request_catalog_returns_empty_reply_immediately() {
        let root_reply = build_agents_reply(&json!({
            "event": "agents_request",
            "request_id": "11111111-2222-4333-8444-555555555555",
            "op": "catalog",
        }))
        .unwrap();
        assert_eq!(root_reply["event"], "agents_reply");
        assert_eq!(root_reply["request_id"], "11111111-2222-4333-8444-555555555555");
        assert_eq!(root_reply["ok"], true);
        assert_eq!(root_reply["result"]["kinds"], json!([]));

        let page_reply = build_agents_reply(&json!({
            "event": "agents_request",
            "request_id": "11111111-2222-4333-8444-555555555555",
            "op": "catalog",
            "kind": "notes",
            "offset": 10,
        }))
        .unwrap();
        assert_eq!(page_reply["ok"], true);
        assert_eq!(page_reply["result"]["items"], json!([]));
        assert_eq!(page_reply["result"]["next_offset"], 10);
        assert_eq!(page_reply["result"]["has_more"], false);

        let unsupported = build_agents_reply(&json!({
            "event": "agents_request",
            "request_id": "11111111-2222-4333-8444-555555555555",
            "op": "entry",
        }))
        .unwrap();
        assert_eq!(unsupported["ok"], false);
        assert!(build_agents_reply(&json!({"event": "agents_request", "op": "catalog"})).is_none());
    }
}

#[test]
fn real_server_binary_and_voice_messages() {
    let data: Value = serde_json::from_str(include_str!("../tests/connect_wire_messages.json")).unwrap();
    let headers = extract_response_headers(&data);
    assert!(headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("X-AutoYou-Binary-HTTP") && v == "1"));
    let frame = data["frame"]
        .as_str()
        .unwrap()
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|x| u8::from_str_radix(std::str::from_utf8(x).unwrap(), 16).unwrap())
        .collect::<Vec<_>>();
    let (kind, id, seq, bytes) = decode_ayb1_frame(&frame).unwrap();
    assert_eq!((kind, id.as_str(), seq), (1, "synthetic_1", 1));
    let file = &data["complete"];
    assert!(valid_hex(file["id"].as_str().unwrap(), 32) && valid_hex(file["token"].as_str().unwrap(), 64));
    assert_eq!(file["mimetype"], infer_mime_and_kind("voice.webm", Some("audio/webm;codecs=opus"), Some("voice")).0);
    assert_eq!(data["chunk_bytes"], CHAT_FILE_CHUNK_BYTES);
    assert_eq!(read_chunk(&data["read"], 0, file["size"].as_u64().unwrap()).unwrap(), bytes);
    assert_eq!(hex_encode(&Sha256::digest(&bytes)), data["sha256"]);
}
