// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The loopback dashboard & local media server: serves the UI over HTTP for
//! the CLI and Linux calls, streams received/sent media files with HTTP 206
//! `Range` support for instant video/audio scrubbing in both desktop WebViews
//! and browsers, and accepts streaming binary file uploads without JSON/RAM
//! overhead. Every API call requires the per-run token and a loopback `Host`.

use crate::engine::{ApiError, CANNOT_SAVE, Engine, NO_SECURE_KEY};
use crate::files::{MAX_TRANSFER_BYTES, MISSING_TRANSFER, OVER_SIZE_LIMIT, sanitize_filename};
use crate::ui;
use autoyou_connect::wire::auth::b64;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full, StreamBody, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::convert::Infallible;
use std::io::SeekFrom;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};

type Body = BoxBody<Bytes, Infallible>;

/// Only this app's own scripts run, and no other page can frame it. Web images load after a click in chat.
const PAGE_POLICY: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
    img-src 'self' data: blob: https: http://127.0.0.1:* http://localhost:*; \
    media-src 'self' blob: mediastream: http://127.0.0.1:* http://localhost:*; \
    connect-src 'self' http://127.0.0.1:* http://localhost:*; \
    object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

const NO_PAGE: &str = "There is no page here. Open AutoYou Connect again from the app.";
const CANNOT_READ: &str = "That file couldn't be read. Try again.";

fn is_trusted_origin(origin: &str, port: u16) -> bool {
    let lower = origin.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "tauri://localhost" | "http://tauri.localhost" | "https://tauri.localhost")
        || lower == format!("http://127.0.0.1:{port}")
        || lower == format!("http://localhost:{port}")
        || lower == format!("http://[::1]:{port}")
}

fn with_trusted_cors(mut response: Response<Body>, origin: Option<&str>, port: u16) -> Response<Body> {
    if let Some(orig) = origin.filter(|o| is_trusted_origin(o, port))
        && let Ok(val) = header::HeaderValue::from_str(orig)
    {
        let headers = response.headers_mut();
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, val);
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            header::HeaderValue::from_static("content-type, x-connect-token, range"),
        );
        headers.insert(header::VARY, header::HeaderValue::from_static("Origin"));
    }
    response
}

fn respond(status: StatusCode, content_type: &str, body: impl Into<Bytes>) -> Response<Body> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .header("x-content-type-options", "nosniff")
        .header("referrer-policy", "no-referrer")
        .header("x-frame-options", "DENY")
        .body(Full::new(body.into()).boxed())
        .unwrap_or_default()
}

fn json_reply(status: StatusCode, value: Value) -> Response<Body> {
    respond(status, "application/json", value.to_string())
}

fn error_reply(error: ApiError) -> Response<Body> {
    json_reply(StatusCode::BAD_REQUEST, json!({"code": error.code, "error": error.message}))
}

#[derive(Clone)]
pub struct Dashboard {
    /// The page URL with its token in the fragment.
    pub url: String,
    /// `http://127.0.0.1:<port>` (for `/api/file/...` and `/api/upload`).
    pub base_url: String,
    pub token: String,
    pub port: u16,
}

/// Serve the dashboard & media endpoints on a loopback address (port 0 picks a free one).
pub async fn serve(engine: Arc<Engine>, listen: SocketAddr) -> Result<Dashboard, ApiError> {
    if !listen.ip().is_loopback() {
        return Err(ApiError::invalid("This page only opens on this computer. Use an address such as 127.0.0.1:8080."));
    }
    let listener = tokio::net::TcpListener::bind(listen).await.map_err(|e| {
        // Not a warning: the command line tries another address after this.
        tracing::debug!(%e, %listen, "dashboard address not available");
        let message = format!("Couldn't open AutoYou Connect at {listen}. Another app may be using it. Try another address.");
        ApiError::new("network", message)
    })?;
    let address = listener.local_addr().map_err(|e| {
        ApiError::logged("network", "Couldn't open AutoYou Connect on this computer. Restart it, then try again.", e)
    })?;
    let token = b64(&autoyou_connect::auth::random_bytes::<18>().map_err(|_| ApiError::invalid(NO_SECURE_KEY))?);
    let base_url = format!("http://{address}");
    let url = format!("{base_url}/#token={token}");
    if let Ok(mut ports) = engine.own_ports.lock() {
        ports.push(address.port());
    }
    if let Ok(mut current) = engine.dashboard_url.lock() {
        *current = Some(url.clone());
    }
    let shared_token = Arc::new(token.clone());
    let port = address.port();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = (tokio::select! {()=engine.node.stopped()=>return, result=listener.accept()=>result}) else {
                continue;
            };
            let _ = socket.set_nodelay(true);
            let (engine, token) = (engine.clone(), shared_token.clone());
            tokio::spawn(async move {
                let service = hyper::service::service_fn(move |request| {
                    let (engine, token) = (engine.clone(), token.clone());
                    async move { Ok::<_, Infallible>(route(engine, &token, port, request).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(socket), service).await;
            });
        }
    });
    Ok(Dashboard { url, base_url, token, port })
}

fn loopback_host(request: &Request<Incoming>) -> bool {
    let host = request.headers().get(header::HOST).and_then(|h| h.to_str().ok()).unwrap_or_default();
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    };
    matches!(name, "127.0.0.1" | "localhost" | "[::1]")
}

fn parse_query(query: Option<&str>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(q) = query else { return map };
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(percent_decode(k), percent_decode(v));
        }
    }
    map
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        if bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn authorized(request: &Request<Incoming>, query: &HashMap<String, String>, token: &str) -> bool {
    use subtle::ConstantTimeEq;
    let header_tok = request.headers().get("x-connect-token").and_then(|h| h.to_str().ok());
    let query_tok = query.get("token").map(String::as_str);
    let supplied = header_tok.or(query_tok).unwrap_or_default();
    supplied.len() == token.len() && bool::from(supplied.as_bytes().ct_eq(token.as_bytes()))
}

async fn route(engine: Arc<Engine>, token: &str, port: u16, request: Request<Incoming>) -> Response<Body> {
    let origin = request.headers().get(header::ORIGIN).and_then(|v| v.to_str().ok()).map(str::to_string);
    if engine.node.is_stopped() {
        return respond(StatusCode::SERVICE_UNAVAILABLE, "text/plain", NO_PAGE);
    }
    let response = route_inner(engine, token, port, request, origin.as_deref()).await;
    with_trusted_cors(response, origin.as_deref(), port)
}

async fn route_inner(
    engine: Arc<Engine>,
    token: &str,
    port: u16,
    request: Request<Incoming>,
    origin: Option<&str>,
) -> Response<Body> {
    if !loopback_host(&request) {
        return respond(StatusCode::MISDIRECTED_REQUEST, "text/plain", "This page only works on this computer.");
    }
    if request.method() == Method::OPTIONS {
        if origin.is_some_and(|o| !is_trusted_origin(o, port)) {
            return respond(StatusCode::FORBIDDEN, "text/plain", "This website is not allowed to use AutoYou Connect.");
        }
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(header::ACCESS_CONTROL_ALLOW_METHODS, "GET, POST, OPTIONS")
            .body(Full::new(Bytes::new()).boxed())
            .unwrap_or_default();
    }
    let path = request.uri().path().to_string();
    if request.method() == Method::GET {
        match path.as_str() {
            "/" | "/index.html" => {
                let mut page = respond(StatusCode::OK, "text/html; charset=utf-8", ui::INDEX);
                page.headers_mut().insert(header::CONTENT_SECURITY_POLICY, header::HeaderValue::from_static(PAGE_POLICY));
                return page;
            }
            "/app.css" => return respond(StatusCode::OK, "text/css; charset=utf-8", ui::CSS),
            "/chat-rich.js" => return respond(StatusCode::OK, "text/javascript; charset=utf-8", ui::CHAT_JS),
            "/chat-rich.css" => return respond(StatusCode::OK, "text/css; charset=utf-8", ui::CHAT_CSS),
            "/app.js" => return respond(StatusCode::OK, "text/javascript; charset=utf-8", ui::JS),
            "/personal.js" => return respond(StatusCode::OK, "text/javascript; charset=utf-8", ui::PERSONAL_JS),
            "/icons.svg" => return respond(StatusCode::OK, "image/svg+xml", ui::ICONS),
            "/oauth-google.svg" => return respond(StatusCode::OK, "image/svg+xml", ui::OAUTH_GOOGLE),
            "/oauth-apple.png" => return respond(StatusCode::OK, "image/png", ui::OAUTH_APPLE),
            "/oauth-github.svg" => return respond(StatusCode::OK, "image/svg+xml", ui::OAUTH_GITHUB),
            "/logo.png" | "/favicon.ico" => return respond(StatusCode::OK, "image/png", ui::LOGO),
            _ => {}
        }
    }
    let Some(command) = path.strip_prefix("/api/").map(str::to_string) else {
        return respond(StatusCode::NOT_FOUND, "text/plain", NO_PAGE);
    };
    let query = parse_query(request.uri().query());
    if !authorized(&request, &query, token) {
        return json_reply(
            StatusCode::UNAUTHORIZED,
            json!({"code": "token", "error": "Open this page from AutoYou Connect so it can sign in."}),
        );
    }
    if request.method() == Method::GET && command == "events" {
        return events(engine);
    }
    if request.method() == Method::GET
        && let Some(file_id) = command.strip_prefix("file/")
    {
        return serve_transfer_file(engine, file_id, &query, request.headers().get(header::RANGE)).await;
    }
    if request.method() == Method::POST && command == "upload" {
        return handle_streaming_upload(engine, query, request.into_body()).await;
    }
    if request.method() != Method::POST {
        return respond(StatusCode::METHOD_NOT_ALLOWED, "text/plain", NO_PAGE);
    }
    // Allow larger JSON payloads (up to 32 MiB) when sending inline base64 voice notes or clipboard images.
    let limited = http_body_util::Limited::new(request.into_body(), 32 * 1024 * 1024);
    let body = match limited.collect().await {
        Ok(collected) => {
            let bytes = collected.to_bytes();
            if bytes.is_empty() {
                json!({})
            } else {
                match serde_json::from_slice(&bytes) {
                    Ok(value) => value,
                    Err(_) => return error_reply(ApiError::invalid("That didn't work. Reload this page, then try again.")),
                }
            }
        }
        Err(_) => return error_reply(ApiError::invalid("That is too large to send this way. Attach it as a file instead.")),
    };
    match crate::api::dispatch(&engine, &command, &body).await {
        Ok(value) => json_reply(StatusCode::OK, value),
        Err(error) => error_reply(error),
    }
}

async fn serve_transfer_file(
    engine: Arc<Engine>,
    file_id: &str,
    query: &HashMap<String, String>,
    range_hdr: Option<&header::HeaderValue>,
) -> Response<Body> {
    let Some(item) = engine.transfers.get(file_id) else {
        return respond(StatusCode::NOT_FOUND, "text/plain", MISSING_TRANSFER);
    };
    let Some(local_path) = item.local_path.filter(|p| p.is_file()) else {
        return respond(StatusCode::NOT_FOUND, "text/plain", "That file is still arriving, or it is no longer on this device.");
    };
    let Ok(mut file) = tokio::fs::File::open(&local_path).await else {
        return respond(StatusCode::NOT_FOUND, "text/plain", CANNOT_READ);
    };
    let Ok(meta) = file.metadata().await else {
        return respond(StatusCode::INTERNAL_SERVER_ERROR, "text/plain", CANNOT_READ);
    };
    let total = meta.len();
    let safe_media = safe_inline_media(&item.mime);
    let download = !safe_media || query.get("download").is_some_and(|v| v == "1" || v == "true");
    let disposition = if download {
        format!("attachment; filename=\"{}\"", sanitize_filename(&item.filename))
    } else {
        format!("inline; filename=\"{}\"", sanitize_filename(&item.filename))
    };

    let (status, start, end) = if let Some(range_str) = range_hdr.and_then(|v| v.to_str().ok())
        && let Some((s, e)) = parse_byte_range(range_str, total)
    {
        if file.seek(SeekFrom::Start(s)).await.is_err() {
            return respond(StatusCode::INTERNAL_SERVER_ERROR, "text/plain", CANNOT_READ);
        }
        (StatusCode::PARTIAL_CONTENT, s, e)
    } else {
        (StatusCode::OK, 0, total.saturating_sub(1))
    };

    let length = if total == 0 { 0 } else { end - start + 1 };
    let stream = futures_util::stream::unfold((file, length), |(mut f, remaining)| async move {
        if remaining == 0 {
            return None;
        }
        let want = (remaining as usize).min(64 * 1024);
        let mut buf = vec![0u8; want];
        match f.read(&mut buf).await {
            Ok(0) | Err(_) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<_, Infallible>(Frame::data(Bytes::from(buf))), (f, remaining - n as u64)))
            }
        }
    });

    let mut builder = Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, if safe_media { item.mime.as_str() } else { "application/octet-stream" })
        .header("content-security-policy", "sandbox; default-src 'none'")
        .header(header::CONTENT_LENGTH, length)
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::CACHE_CONTROL, "private, no-store")
        .header("x-content-type-options", "nosniff");
    if status == StatusCode::PARTIAL_CONTENT {
        builder = builder.header(header::CONTENT_RANGE, format!("bytes {start}-{end}/{total}"));
    }
    builder.body(StreamBody::new(stream).boxed()).unwrap_or_default()
}

fn parse_byte_range(hdr: &str, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    let spec = hdr.trim().strip_prefix("bytes=")?;
    let first = spec.split(',').next()?.trim();
    let (start_s, end_s) = first.split_once('-')?;
    if start_s.is_empty() {
        let suffix: u64 = end_s.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start: u64 = start_s.parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if end_s.is_empty() { total - 1 } else { end_s.parse::<u64>().ok()?.min(total - 1) };
    (start <= end).then_some((start, end))
}

async fn handle_streaming_upload(engine: Arc<Engine>, query: HashMap<String, String>, mut body: Incoming) -> Response<Body> {
    let conversation = query.get("conversation").cloned().unwrap_or_default();
    if conversation.is_empty() {
        return error_reply(ApiError::invalid("Choose who to send it to first."));
    }
    let filename = sanitize_filename(query.get("filename").map(String::as_str).unwrap_or("attachment"));
    let mime = query.get("mime").cloned().filter(|s| !s.is_empty());
    let kind = query.get("kind").cloned().filter(|s| !s.is_empty());
    let caption = query.get("caption").cloned().unwrap_or_default();
    let duration_ms = query.get("duration_ms").and_then(|v| v.parse::<u64>().ok());

    let _ = tokio::fs::create_dir_all(engine.transfers.staged_dir()).await;
    let Ok(rand_suffix) = autoyou_connect::auth::random_bytes::<6>() else {
        return error_reply(ApiError::invalid(NO_SECURE_KEY));
    };
    let suffix = b64(&rand_suffix);
    let staged_path = engine.transfers.staged_dir().join(format!("{suffix}_{filename}"));

    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let Ok(std_file) = opts.open(&staged_path) else {
        return error_reply(ApiError::new("storage", CANNOT_SAVE));
    };
    let mut file = tokio::fs::File::from_std(std_file);
    let mut written = 0u64;

    while let Some(next_frame) = body.frame().await {
        let Ok(frame) = next_frame else {
            let _ = tokio::fs::remove_file(&staged_path).await;
            return error_reply(ApiError::new("network", "The file didn't finish uploading. Send it again."));
        };
        if let Ok(chunk) = frame.into_data() {
            written += chunk.len() as u64;
            if written > MAX_TRANSFER_BYTES {
                let _ = tokio::fs::remove_file(&staged_path).await;
                return error_reply(ApiError::invalid(OVER_SIZE_LIMIT));
            }
            if file.write_all(&chunk).await.is_err() {
                let _ = tokio::fs::remove_file(&staged_path).await;
                return error_reply(ApiError::new("storage", CANNOT_SAVE));
            }
        }
    }
    let _ = file.flush().await;
    drop(file);

    match engine.send_file_path(&conversation, staged_path, Some(filename), mime, kind, caption, duration_ms).await {
        Ok(val) => json_reply(StatusCode::OK, val),
        Err(err) => error_reply(err),
    }
}

fn events(engine: Arc<Engine>) -> Response<Body> {
    let receiver = engine.events.subscribe();
    let stream = futures_util::stream::unfold(receiver, |mut receiver| async move {
        let frame = match tokio::time::timeout(Duration::from_secs(15), receiver.recv()).await {
            Ok(Ok(value)) => Bytes::from(format!("data: {value}\n\n")),
            Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => Bytes::from_static(b"data: {\"type\":\"state\"}\n\n"),
            Ok(Err(_)) => return None,
            Err(_) => Bytes::from_static(b": keepalive\n\n"),
        };
        Some((Ok::<_, Infallible>(Frame::data(frame)), receiver))
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .header(header::CACHE_CONTROL, "no-store")
        .body(BodyExt::boxed(StreamBody::new(stream)))
        .unwrap_or_default()
}

fn safe_inline_media(mime: &str) -> bool {
    matches!(
        mime,
        "image/png"
            | "image/jpeg"
            | "image/webp"
            | "image/gif"
            | "image/avif"
            | "image/heic"
            | "audio/webm"
            | "audio/ogg"
            | "audio/opus"
            | "audio/mpeg"
            | "audio/wav"
            | "audio/mp4"
            | "audio/flac"
            | "video/webm"
            | "video/mp4"
            | "video/quicktime"
            | "video/x-matroska"
    )
}

#[test]
fn only_passive_media_may_open_inside_the_dashboard() {
    for mime in ["text/html", "image/svg+xml", "application/xml", "application/pdf", "text/javascript", "image/png;foo"] {
        assert!(!safe_inline_media(mime));
    }
    for mime in ["image/png", "audio/ogg", "video/mp4"] {
        assert!(safe_inline_media(mime));
    }
}

#[test]
fn cors_only_trusts_exact_dashboard_port_and_tauri_origins() {
    for ok in [
        "http://127.0.0.1:43210",
        "http://localhost:43210",
        "http://[::1]:43210",
        "tauri://localhost",
        "http://tauri.localhost",
        "https://tauri.localhost",
    ] {
        assert!(is_trusted_origin(ok, 43210), "{ok}");
    }
    for bad in [
        "null",
        "chrome-extension://abcdefghijklmnop",
        "http://127.0.0.1:43211",
        "http://localhost:8080",
        "http://127.0.0.1:43210.evil.example",
        "https://example.com",
    ] {
        assert!(!is_trusted_origin(bad, 43210), "{bad}");
    }
}
