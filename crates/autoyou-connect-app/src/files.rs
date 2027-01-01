// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! High-speed, disk-backed bidirectional file and media transfers.
//!
//! Files stream directly between disk and a `Lane::Binary` `ConnectStream`
//! in 64 KiB chunks (never buffered whole in memory), support byte-offset
//! resume across reconnects, verify end-to-end SHA-256 digests before
//! committing, and return a signed-session delivery receipt over the reverse
//! half of the stream.

use crate::engine::{ApiError, CANNOT_SAVE, NO_SECURE_KEY};
use autoyou_connect::{
    ConnectError,
    core::{IncomingStream, Session},
    wire::{Lane, auth::b64, now_ms},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;

pub const STREAM_KIND: &str = "file-transfer";
pub const MAX_TRANSFER_BYTES: u64 = 5 * 1024 * 1024 * 1024;
const DISK_CHUNK_BYTES: usize = 64 * 1024;
const MAX_TRACKED_ITEMS: usize = 500;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(100);
/// Sent to the other device when a file fails its check. Both sides show it in plain words.
const CHECKSUM_MISMATCH: &str = "SHA-256 checksum mismatch";

pub(crate) const OVER_SIZE_LIMIT: &str = "That file is larger than 5 GB, the most you can send at once.";
pub(crate) const UNREADABLE_FILE: &str = "That file couldn't be read. Check that it still exists, then choose it again.";
pub(crate) const MISSING_TRANSFER: &str = "That file is no longer in your list of files.";
const CANCELLED: &str = "You cancelled this file.";
const DAMAGED: &str = "The file arrived damaged. Ask for it again.";
const SEND_INTERRUPTED: &str = "The connection dropped before the whole file was sent. Reconnect, then send it again.";
const UNREADABLE_OFFER: &str = "The other device sent a file that couldn't be accepted. Ask for it again.";
const RECEIVE_INTERRUPTED: &str = "The connection dropped before the whole file arrived. Reconnect, then ask for it again.";
const REFUSED: &str = "The other device didn't accept the file. Send it again, or ask its owner.";
const NOT_CONFIRMED: &str = "The other device didn't confirm that the file arrived. Ask its owner, or send it again.";

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

/// Invisible characters that reorder or hide part of a name, so `invoice<RLO>fdp.exe` reads as `invoiceexe.pdf`.
fn hides_text(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

/// Windows opens these names as devices in every folder, with or without an extension.
fn is_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT")).is_some_and(|n| matches!(n.as_bytes(), [b'1'..=b'9']))
}

pub fn sanitize_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or(raw);
    let cleaned: String = base
        .chars()
        .filter(|c| !hides_text(*c))
        .map(|c| if c.is_control() || matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') { '_' } else { c })
        .take(200)
        .collect();
    let trimmed = cleaned.trim_matches(|c: char| c == '.' || c.is_whitespace());
    if trimmed.is_empty() {
        "attachment".into()
    } else if is_device_name(trimmed) {
        format!("_{trimmed}")
    } else {
        trimmed.to_string()
    }
}

pub fn infer_mime_and_kind(filename: &str, explicit_mime: Option<&str>, explicit_kind: Option<&str>) -> (String, String) {
    let ext = filename.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default();
    let guessed_mime = match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "avif" => "image/avif",
        "heic" => "image/heic",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mkv" => "video/x-matroska",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" | "oga" => "audio/ogg",
        "opus" => "audio/opus",
        "m4a" | "aac" => "audio/mp4",
        "flac" => "audio/flac",
        "pdf" => "application/pdf",
        "txt" | "md" | "log" | "rs" | "py" | "js" | "ts" | "json" | "toml" | "yaml" | "yml" => "text/plain",
        "zip" => "application/zip",
        "tar" => "application/x-tar",
        "gz" | "tgz" => "application/gzip",
        _ => "application/octet-stream",
    };
    let mime = explicit_mime
        .map(|m| m.split(';').next().unwrap_or_default().trim())
        .filter(|m| !m.is_empty() && *m != "application/octet-stream" && m.contains('/'))
        .unwrap_or(guessed_mime)
        .to_string();
    let kind = match explicit_kind.map(str::trim).filter(|k| !k.is_empty()) {
        Some("voice") => "voice",
        Some("image") => "image",
        Some("video") => "video",
        Some("audio") => "audio",
        Some("file") => "file",
        _ if mime.starts_with("image/") => "image",
        _ if mime.starts_with("video/") => "video",
        _ if mime.starts_with("audio/") => "audio",
        _ => "file",
    };
    (mime, kind.to_string())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn new_transfer_id() -> String {
    match autoyou_connect::auth::random_bytes::<16>() {
        Ok(bytes) => hex_encode(&bytes),
        Err(_) => format!("tx{:016x}", now_ms()),
    }
}

pub async fn sha256_file(path: &Path) -> Result<(u64, String), ApiError> {
    let mut file = tokio::fs::File::open(path).await.map_err(|e| ApiError::logged("invalid", UNREADABLE_FILE, e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).await.map_err(|e| ApiError::logged("storage", UNREADABLE_FILE, e))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((total, hex_encode(&hasher.finalize())))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferItem {
    pub id: String,
    pub conversation: String,
    pub direction: String,
    pub filename: String,
    pub mime: String,
    pub media_kind: String,
    pub size: u64,
    pub transferred: u64,
    pub speed_bps: u64,
    pub status: String,
    pub sha256: String,
    pub verified: bool,
    pub from_id: String,
    pub from_name: String,
    pub mine: bool,
    pub caption: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<PathBuf>,
}

impl TransferItem {
    pub fn to_public_json(&self) -> Value {
        json!({
            "id": self.id,
            "conversation": self.conversation,
            "direction": self.direction,
            "filename": self.filename,
            "mime": self.mime,
            "media_kind": self.media_kind,
            "size": self.size,
            "transferred": self.transferred,
            "speed_bps": self.speed_bps,
            "status": self.status,
            "sha256": self.sha256,
            "verified": self.verified,
            "from_id": self.from_id,
            "from_name": self.from_name,
            "mine": self.mine,
            "caption": self.caption,
            "duration_ms": self.duration_ms,
            "error": self.error,
            "at_ms": self.at_ms,
            "ready": self.local_path.as_ref().is_some_and(|p| p.is_file()),
            "saved_path": self.local_path.as_ref().map(|p| p.display().to_string()),
        })
    }
}

#[derive(Clone)]
pub struct OutgoingSpec {
    pub id: String,
    pub conversation: String,
    pub source_path: PathBuf,
    pub filename: String,
    pub mime: String,
    pub media_kind: String,
    pub size: u64,
    pub sha256: String,
    pub from_id: String,
    pub from_name: String,
    pub caption: String,
    pub space: bool,
    pub duration_ms: Option<u64>,
}

// Count reservations before creating a file. The disk scan also covers evicted
// index entries and partial files from an earlier process.
pub(crate) struct Reservation(std::sync::Arc<Mutex<(u64, usize)>>, u64);
impl Drop for Reservation {
    fn drop(&mut self) {
        let mut totals = lock(&self.0);
        totals.0 -= self.1;
        totals.1 -= 1;
    }
}

pub struct TransferStore {
    receiving: Mutex<std::collections::HashSet<String>>,
    reserved: std::sync::Arc<Mutex<(u64, usize)>>,
    root: PathBuf,
    staged_dir: PathBuf,
    items: Mutex<BTreeMap<String, TransferItem>>,
    cancels: Mutex<HashMap<String, watch::Sender<bool>>>,
}

impl TransferStore {
    pub fn open(state_dir: &Path) -> Self {
        let root = state_dir.join("transfers");
        let staged_dir = root.join("staged");
        let _ = create_private_dir(&root);
        let _ = create_private_dir(&staged_dir);
        let items = load_index(&root.join("index.json"));
        Self {
            receiving: Mutex::default(),
            reserved: Default::default(),
            root,
            staged_dir,
            items: Mutex::new(items),
            cancels: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn reserve_download(&self, size: u64) -> Result<Reservation, ApiError> {
        let mut pending = lock(&self.reserved);
        let mut used = pending.0.saturating_add(size);
        let mut count = pending.1;
        let failed = |e| ApiError::logged("storage", CANNOT_SAVE, e);
        for dir in [&self.root, &self.staged_dir] {
            for entry in std::fs::read_dir(dir).map_err(failed)? {
                let entry = entry.map_err(failed)?;
                if entry.file_type().map_err(failed)?.is_file() && entry.file_name() != "index.json" {
                    used = used.saturating_add(entry.metadata().map_err(failed)?.len());
                    count += 1;
                }
            }
        }
        if used > 2 * MAX_TRANSFER_BYTES || count >= MAX_TRACKED_ITEMS * 2 {
            return Err(ApiError::new("storage", "The transfer folder is full. Move older files out and try again."));
        }
        pending.0 += size;
        pending.1 += 1;
        Ok(Reservation(self.reserved.clone(), size))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn staged_dir(&self) -> &Path {
        &self.staged_dir
    }

    /// Persist a staged upload from raw bytes (clipboard, voice note, or dashboard upload).
    pub async fn stage_bytes(&self, filename: &str, bytes: &[u8]) -> Result<PathBuf, ApiError> {
        if bytes.len() as u64 > MAX_TRANSFER_BYTES {
            return Err(ApiError::invalid(OVER_SIZE_LIMIT));
        }
        let _ = create_private_dir(&self.staged_dir);
        let safe = sanitize_filename(filename);
        let suffix = b64(&autoyou_connect::auth::random_bytes::<6>().map_err(|_| ApiError::invalid(NO_SECURE_KEY))?);
        let path = self.staged_dir.join(format!("{suffix}_{safe}"));
        write_private_file(&path, bytes).await?;
        Ok(path)
    }

    pub fn upsert(&self, item: TransferItem) -> Value {
        let public = item.to_public_json();
        let mut items = lock(&self.items);
        items.insert(item.id.clone(), item);
        while items.len() > MAX_TRACKED_ITEMS {
            let oldest = items.iter().min_by_key(|(_, v)| v.at_ms).map(|(k, _)| k.clone());
            if let Some(key) = oldest {
                items.remove(&key);
            } else {
                break;
            }
        }
        save_index(&self.root.join("index.json"), &items);
        public
    }

    pub fn update(&self, id: &str, f: impl FnOnce(&mut TransferItem)) -> Option<Value> {
        let mut items = lock(&self.items);
        let item = items.get_mut(id)?;
        f(item);
        let done = matches!(item.status.as_str(), "completed" | "failed" | "cancelled");
        let out = item.to_public_json();
        if done {
            save_index(&self.root.join("index.json"), &items);
        }
        Some(out)
    }

    pub fn get(&self, id: &str) -> Option<TransferItem> {
        lock(&self.items).get(id).cloned()
    }

    pub fn list(&self, conversation: Option<&str>) -> Vec<Value> {
        let items = lock(&self.items);
        let mut list: Vec<&TransferItem> =
            items.values().filter(|item| conversation.is_none_or(|c| c.is_empty() || item.conversation == c)).collect();
        list.sort_by_key(|item| item.at_ms);
        list.into_iter().map(TransferItem::to_public_json).collect()
    }

    pub fn register_cancel(&self, id: &str) -> watch::Receiver<bool> {
        let (tx, rx) = watch::channel(false);
        lock(&self.cancels).insert(id.to_string(), tx);
        rx
    }

    pub fn finish_cancel(&self, id: &str) {
        lock(&self.cancels).remove(id);
    }

    pub fn cancel(&self, id: &str) -> bool {
        let signaled = if let Some(tx) = lock(&self.cancels).remove(id) {
            let _ = tx.send(true);
            true
        } else {
            false
        };
        self.update(id, |item| {
            if matches!(item.status.as_str(), "sending" | "receiving") {
                item.status = "cancelled".into();
                item.speed_bps = 0;
            }
        });
        signaled
    }

    /// Copy a completed file to a destination directory (e.g. ~/Downloads).
    pub async fn export_to(&self, id: &str, target_dir: &Path) -> Result<PathBuf, ApiError> {
        let item = self.get(id).ok_or_else(|| ApiError::invalid(MISSING_TRANSFER))?;
        let source = item
            .local_path
            .as_ref()
            .filter(|p| p.is_file())
            .ok_or_else(|| ApiError::invalid("That file is still arriving, or it is no longer on this device."))?;
        let not_saved = |e: std::io::Error| {
            let message = "Couldn't save the file to that folder. Check that you can add files there and that it has free space.";
            ApiError::logged("storage", message, e)
        };
        tokio::fs::create_dir_all(target_dir).await.map_err(not_saved)?;
        let base = sanitize_filename(&item.filename);
        let mut dest = target_dir.join(&base);
        if dest.exists() {
            let (stem, ext) =
                base.rsplit_once('.').map(|(s, e)| (s.to_string(), format!(".{e}"))).unwrap_or((base.clone(), String::new()));
            for idx in 1..1000 {
                let candidate = target_dir.join(format!("{stem} ({idx}){ext}"));
                if !candidate.exists() {
                    dest = candidate;
                    break;
                }
            }
        }
        tokio::fs::copy(source, &dest).await.map_err(not_saved)?;
        Ok(dest)
    }
}

pub fn is_file_stream(incoming: &IncomingStream) -> bool {
    incoming.lane() == Lane::Binary && incoming.metadata().get("kind").and_then(Value::as_str) == Some(STREAM_KIND)
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

/// Stream a file from disk over an established `Session` (`Lane::Binary`).
pub async fn send_stream(
    store: Arc<TransferStore>,
    session: Session,
    spec: OutgoingSpec,
    mut cancel_rx: watch::Receiver<bool>,
    on_emit: impl Fn(Value) + Send + Sync + 'static,
) -> Result<TransferItem, ApiError> {
    let meta = json!({
        "kind": STREAM_KIND,
        "transfer_id": spec.id,
        "filename": spec.filename,
        "mime": spec.mime,
        "media_kind": spec.media_kind,
        "size": spec.size,
        "sha256": spec.sha256,
        "caption": spec.caption,
        "from_id": spec.from_id,
        "from_name": spec.from_name,
        "space": spec.space,
        "duration_ms": spec.duration_ms,
    });
    let mut stream = session.open_stream(Lane::Binary, meta).await.map_err(|error| match error {
        ConnectError::Denied(reason) => ApiError::logged("denied", REFUSED, reason),
        other => other.into(),
    })?;
    let resume_offset = stream.metadata().get("offset").and_then(Value::as_u64).unwrap_or(0).min(spec.size);

    let mut file = tokio::fs::File::open(&spec.source_path).await.map_err(|e| ApiError::logged("storage", UNREADABLE_FILE, e))?;
    if resume_offset > 0 {
        file.seek(SeekFrom::Start(resume_offset)).await.map_err(|e| ApiError::logged("storage", UNREADABLE_FILE, e))?;
    }

    let mut sent = resume_offset;
    let started = Instant::now();
    let mut last_emit = Instant::now() - PROGRESS_INTERVAL;
    let mut buf = vec![0u8; DISK_CHUNK_BYTES];

    while sent < spec.size {
        let want = ((spec.size - sent) as usize).min(DISK_CHUNK_BYTES);
        let n = tokio::select! {
            res = file.read(&mut buf[..want]) => res.map_err(|e| ApiError::logged("storage", UNREADABLE_FILE, e))?,
            () = wait_cancelled(&mut cancel_rx) => {
                let _ = stream.shutdown().await;
                return Err(ApiError::new("cancelled", CANCELLED));
            }
        };
        if n == 0 {
            return Err(ApiError::invalid("The file changed while it was being sent. Send it again."));
        }
        tokio::select! {
            res = stream.write_all(&buf[..n]) => res.map_err(|e| ApiError::logged("network", SEND_INTERRUPTED, e))?,
            () = wait_cancelled(&mut cancel_rx) => {
                return Err(ApiError::new("cancelled", CANCELLED));
            }
        }
        sent += n as u64;
        if last_emit.elapsed() >= PROGRESS_INTERVAL || sent == spec.size {
            let elapsed = started.elapsed().as_secs_f64().max(0.001);
            let speed = ((sent - resume_offset) as f64 / elapsed) as u64;
            if let Some(updated) = store.update(&spec.id, |item| {
                item.transferred = sent;
                item.speed_bps = speed;
            }) {
                on_emit(json!({"type": "transfer", "transfer": updated}));
            }
            last_emit = Instant::now();
        }
    }

    stream.shutdown().await.map_err(|e| ApiError::logged("network", SEND_INTERRUPTED, e))?;

    // Wait for receiver SHA-256 verification receipt (scaled for large multi-GB flushes).
    const MAX_RECEIPT_BYTES: u64 = 16 * 1024;
    let mut reader = BufReader::new(stream.take(MAX_RECEIPT_BYTES + 1));
    let mut line = String::new();
    let receipt = tokio::time::timeout(receipt_timeout_for_size(spec.size), reader.read_line(&mut line))
        .await
        .map_err(|_| ApiError::new("timeout", NOT_CONFIRMED))?
        .map_err(|e| ApiError::logged("network", NOT_CONFIRMED, e))?;
    if receipt == 0 || receipt as u64 > MAX_RECEIPT_BYTES {
        return Err(ApiError::new("network", NOT_CONFIRMED));
    }
    let parsed: Value = serde_json::from_str(line.trim()).unwrap_or_else(|_| json!({"ok": false}));
    if parsed.get("ok").and_then(Value::as_bool) != Some(true) {
        let reason: String = parsed.get("error").and_then(Value::as_str).unwrap_or("no reason given").chars().take(200).collect();
        let message = if reason.starts_with(CHECKSUM_MISMATCH) {
            "The file arrived damaged on the other device. Send it again."
        } else {
            REFUSED
        };
        return Err(ApiError::logged("denied", message, reason));
    }

    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    let final_speed = ((spec.size.saturating_sub(resume_offset)) as f64 / elapsed) as u64;
    if let Some(updated) = store.update(&spec.id, |item| {
        item.transferred = spec.size;
        item.speed_bps = final_speed;
        item.status = "completed".into();
        item.verified = true;
    }) {
        on_emit(json!({"type": "transfer", "transfer": updated}));
    }
    store.get(&spec.id).ok_or_else(|| ApiError::invalid(MISSING_TRANSFER))
}

/// Receive an incoming `Lane::Binary` file stream onto disk with resume & SHA-256 check.
pub async fn receive_stream(
    store: Arc<TransferStore>,
    incoming: IncomingStream,
    conversation: String,
    sender_id: String,
    sender_name: String,
    on_emit: impl Fn(Value) + Send + Sync + 'static,
) -> Result<TransferItem, ApiError> {
    let meta = incoming.metadata().clone();
    let raw_id = meta.get("transfer_id").and_then(Value::as_str).unwrap_or_default();
    if raw_id.len() < 8 || raw_id.len() > 64 || !raw_id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        incoming.reject("invalid transfer_id").await;
        return Err(ApiError::logged("invalid", UNREADABLE_OFFER, "invalid transfer_id"));
    }
    let size = match meta.get("size").and_then(Value::as_u64) {
        Some(s) if s <= MAX_TRANSFER_BYTES => s,
        _ => {
            incoming.reject("file exceeds maximum allowed size").await;
            return Err(ApiError::invalid("That file is larger than 5 GB, the most you can receive at once."));
        }
    };
    let expected_sha = meta.get("sha256").and_then(Value::as_str).unwrap_or_default().to_ascii_lowercase();
    if expected_sha.len() != 64 || !expected_sha.bytes().all(|b| b.is_ascii_hexdigit()) {
        incoming.reject("invalid sha256").await;
        return Err(ApiError::logged("invalid", UNREADABLE_OFFER, "missing or invalid SHA-256 digest"));
    }
    let filename = sanitize_filename(meta.get("filename").and_then(Value::as_str).unwrap_or("attachment"));
    let (mime, media_kind) =
        infer_mime_and_kind(&filename, meta.get("mime").and_then(Value::as_str), meta.get("media_kind").and_then(Value::as_str));
    let caption: String = meta.get("caption").and_then(Value::as_str).unwrap_or_default().chars().take(2000).collect();
    let duration_ms = meta.get("duration_ms").and_then(Value::as_u64);

    let _ = create_private_dir(store.root());
    // Resume only the same digest from the same authenticated connection
    // identity. A remote transfer number is never a local pathname.
    let local_id = hex_encode(&Sha256::digest(format!("{conversation}\0{raw_id}\0{expected_sha}").as_bytes())[..16]);
    let raw_id = local_id.as_str();
    if !lock(&store.receiving).insert(local_id.clone()) {
        incoming.reject("transfer already in progress").await;
        return Err(ApiError::invalid("This file is already being received."));
    }
    struct Receiving<'a>(&'a TransferStore, &'a str);
    impl Drop for Receiving<'_> {
        fn drop(&mut self) {
            lock(&self.0.receiving).remove(self.1);
        }
    }
    let _receiving = Receiving(&store, raw_id);
    let part_path = store.root().join(format!("{raw_id}.part"));
    let final_path = store.root().join(format!("{raw_id}_{filename}"));

    // If we already verified and saved this exact transfer, accept at full offset immediately.
    if final_path.is_file()
        && let Ok((existing_size, existing_sha)) = sha256_file(&final_path).await
        && existing_size == size
        && constant_time_hex_eq(&existing_sha, &expected_sha)
    {
        let mut stream = incoming.accept(json!({"ok": true, "offset": size})).await?;
        let _ = stream.write_all(b"{\"ok\":true,\"verified\":true}\n").await;
        let _ = stream.shutdown().await;
        let item = TransferItem {
            id: raw_id.to_string(),
            conversation,
            direction: "download".into(),
            filename,
            mime,
            media_kind,
            size,
            transferred: size,
            speed_bps: 0,
            status: "completed".into(),
            sha256: expected_sha,
            verified: true,
            from_id: sender_id,
            from_name: sender_name,
            mine: false,
            caption,
            duration_ms,
            error: None,
            at_ms: now_ms(),
            local_path: Some(final_path),
        };
        let public = store.upsert(item.clone());
        on_emit(json!({"type": "transfer", "transfer": public}));
        return Ok(item);
    }

    let mut hasher = Sha256::new();
    let mut resume_offset = 0u64;
    if let Ok(meta_fs) = tokio::fs::metadata(&part_path).await
        && meta_fs.is_file()
        && meta_fs.len() < size
        && meta_fs.len() > 0
        && let Ok(mut existing) = tokio::fs::File::open(&part_path).await
    {
        let mut buf = vec![0u8; 128 * 1024];
        let mut hashed = 0u64;
        let mut ok = true;
        loop {
            match existing.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    hasher.update(&buf[..n]);
                    hashed += n as u64;
                }
                Err(_) => {
                    ok = false;
                    break;
                }
            }
        }
        if ok && hashed == meta_fs.len() {
            resume_offset = hashed;
        } else {
            hasher = Sha256::new();
        }
    }

    let _reservation = store.reserve_download(size - resume_offset)?;
    let mut file =
        open_part_file(&part_path, resume_offset > 0).await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
    if resume_offset > 0 {
        file.seek(SeekFrom::Start(resume_offset)).await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
    }

    let mut cancel_rx = store.register_cancel(raw_id);
    let initial = TransferItem {
        id: raw_id.to_string(),
        conversation: conversation.clone(),
        direction: "download".into(),
        filename: filename.clone(),
        mime: mime.clone(),
        media_kind: media_kind.clone(),
        size,
        transferred: resume_offset,
        speed_bps: 0,
        status: "receiving".into(),
        sha256: expected_sha.clone(),
        verified: false,
        from_id: sender_id,
        from_name: sender_name,
        mine: false,
        caption,
        duration_ms,
        error: None,
        at_ms: now_ms(),
        local_path: None,
    };
    let public = store.upsert(initial);
    on_emit(json!({"type": "transfer", "transfer": public}));

    let mut stream = incoming.accept(json!({"ok": true, "offset": resume_offset})).await?;
    let mut received = resume_offset;
    let started = Instant::now();
    let mut last_emit = Instant::now() - PROGRESS_INTERVAL;
    let mut buf = vec![0u8; DISK_CHUNK_BYTES];

    let outcome: Result<(), ApiError> = async {
        while received < size {
            let want = ((size - received) as usize).min(DISK_CHUNK_BYTES);
            let n = tokio::select! {
                res = stream.read(&mut buf[..want]) => res.map_err(|e| ApiError::logged("network", RECEIVE_INTERRUPTED, e))?,
                () = wait_cancelled(&mut cancel_rx) => {
                    return Err(ApiError::new("cancelled", CANCELLED));
                }
            };
            if n == 0 {
                return Err(ApiError::new("network", RECEIVE_INTERRUPTED));
            }
            file.write_all(&buf[..n]).await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
            hasher.update(&buf[..n]);
            received += n as u64;

            if last_emit.elapsed() >= PROGRESS_INTERVAL || received == size {
                let elapsed = started.elapsed().as_secs_f64().max(0.001);
                let speed = ((received - resume_offset) as f64 / elapsed) as u64;
                if let Some(updated) = store.update(raw_id, |item| {
                    item.transferred = received;
                    item.speed_bps = speed;
                }) {
                    on_emit(json!({"type": "transfer", "transfer": updated}));
                }
                last_emit = Instant::now();
            }
        }
        file.flush().await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
        file.sync_all().await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
        Ok(())
    }
    .await;

    store.finish_cancel(raw_id);
    drop(file);

    if let Err(err) = outcome {
        if let Some(updated) = store.update(raw_id, |item| {
            item.status = if err.code == "cancelled" { "cancelled".into() } else { "failed".into() };
            item.speed_bps = 0;
            item.error = Some(err.message.clone());
        }) {
            on_emit(json!({"type": "transfer", "transfer": updated}));
        }
        let _ = stream.shutdown().await;
        return Err(err);
    }

    let actual_sha = hex_encode(&hasher.finalize());
    if !constant_time_hex_eq(&actual_sha, &expected_sha) {
        let _ = tokio::fs::remove_file(&part_path).await;
        let reply = format!("{{\"ok\":false,\"error\":\"{CHECKSUM_MISMATCH}\"}}\n");
        let _ = stream.write_all(reply.as_bytes()).await;
        let _ = stream.shutdown().await;
        if let Some(updated) = store.update(raw_id, |item| {
            item.status = "failed".into();
            item.speed_bps = 0;
            item.error = Some(DAMAGED.into());
        }) {
            on_emit(json!({"type": "transfer", "transfer": updated}));
        }
        return Err(ApiError::logged("corrupt", DAMAGED, CHECKSUM_MISMATCH));
    }

    tokio::fs::rename(&part_path, &final_path).await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
    let _ = stream.write_all(b"{\"ok\":true,\"verified\":true}\n").await;
    let _ = stream.shutdown().await;

    let elapsed = started.elapsed().as_secs_f64().max(0.001);
    let final_speed = ((size.saturating_sub(resume_offset)) as f64 / elapsed) as u64;
    if let Some(updated) = store.update(raw_id, |item| {
        item.transferred = size;
        item.speed_bps = final_speed;
        item.status = "completed".into();
        item.verified = true;
        item.local_path = Some(final_path.clone());
    }) {
        on_emit(json!({"type": "transfer", "transfer": updated}));
    }
    store.get(raw_id).ok_or_else(|| ApiError::invalid(MISSING_TRANSFER))
}

fn constant_time_hex_eq(a: &str, b: &str) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

async fn open_part_file(path: &Path, append: bool) -> std::io::Result<tokio::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).read(true);
    if !append {
        opts.truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let std_file = opts.open(path)?;
    Ok(tokio::fs::File::from_std(std_file))
}

async fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), ApiError> {
    let mut file = open_part_file(path, false).await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
    file.write_all(bytes).await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
    file.flush().await.map_err(|e| ApiError::logged("storage", CANNOT_SAVE, e))?;
    Ok(())
}

fn load_index(path: &Path) -> BTreeMap<String, TransferItem> {
    let Ok(bytes) = std::fs::read(path) else { return BTreeMap::new() };
    let Ok(mut map) = serde_json::from_slice::<BTreeMap<String, TransferItem>>(&bytes) else {
        return BTreeMap::new();
    };
    for item in map.values_mut() {
        if matches!(item.status.as_str(), "sending" | "receiving") {
            item.status = "failed".into();
            item.speed_bps = 0;
            item.error = Some("This stopped because AutoYou Connect closed before the file finished.".into());
        }
    }
    map
}

fn save_index(path: &Path, items: &BTreeMap<String, TransferItem>) {
    if let Ok(bytes) = serde_json::to_vec(items) {
        let _ = autoyou_connect::auth::store::write_atomic(path, &bytes);
    }
}

pub(crate) fn receipt_timeout_for_size(size: u64) -> Duration {
    Duration::from_secs(60 + (size / (16 * 1024 * 1024)).min(600))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_timeout_scales_for_large_files() {
        assert_eq!(receipt_timeout_for_size(0), Duration::from_secs(60));
        assert!(receipt_timeout_for_size(MAX_TRANSFER_BYTES) >= Duration::from_secs(360));
    }

    #[test]
    fn sanitizes_dangerous_filenames() {
        assert_eq!(sanitize_filename("../../etc/passwd"), "passwd");
        assert_eq!(sanitize_filename("..\\secret\\report:2026?.pdf"), "report_2026_.pdf");
        assert_eq!(sanitize_filename("..."), "attachment");
        assert_eq!(sanitize_filename("invoice\u{202E}fdp.exe"), "invoicefdp.exe");
        assert_eq!(sanitize_filename("\u{200B}\u{2066}"), "attachment");
        for device in ["CON", "nul.txt", "Com1.tar.gz", "LPT9"] {
            assert_eq!(sanitize_filename(device), format!("_{device}"));
        }
        for plain in ["console.txt", "com0", "COM10.log", "résumé 履歴書.pdf"] {
            assert_eq!(sanitize_filename(plain), plain);
        }
    }

    #[test]
    fn infers_media_kinds_from_extension_and_mime() {
        assert_eq!(infer_mime_and_kind("clip.mp4", None, None), ("video/mp4".into(), "video".into()));
        assert_eq!(infer_mime_and_kind("note.webm", Some("audio/webm"), Some("voice")), ("audio/webm".into(), "voice".into()));
        assert_eq!(infer_mime_and_kind("shot.png", None, None), ("image/png".into(), "image".into()));
    }
}
