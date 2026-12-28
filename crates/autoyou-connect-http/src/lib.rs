// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Share already-built local apps through an AutoYou Connect session.
//!
//! **Host:** register a [`ServiceSpec`] ("web" → `http://127.0.0.1:3000`,
//! "admin" → `https://127.0.0.1:8443`, "db" → `tcp://127.0.0.1:5432`) and
//! run [`serve_streams`]. Only operator-registered targets are reachable; a
//! peer can never name an arbitrary address.
//!
//! **Peer:** [`forward`] opens a local listener (for example
//! `127.0.0.1:8080`) whose every connection becomes a stream to the service,
//! byte for byte — HTTP/1.1, HTTP/2, WebSockets, server-sent events and TLS
//! all pass through unchanged. [`request`] is the in-process Rust client.
//!
//! **Envelope HTTP:** [`answer_envelope`] serves `http_request` envelopes
//! (the `shared/datachannel_manager.py` contract) for small requests from
//! browser and mobile clients that speak the AutoYou envelope.

use autoyou_connect_core::{ConnectError, ConnectStream, EnvelopeHandler, IncomingStream, Session};
use autoyou_connect_wire::{Lane, MessageType, envelope::Envelope};
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

pub mod proxy;
pub mod tls;

const UPSTREAM_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ENVELOPE_BODY: usize = 512 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("invalid service: {0}")]
    InvalidService(String),
    #[error("unknown service {0:?}")]
    UnknownService(String),
    #[error("upstream unreachable: {0}")]
    Upstream(String),
    #[error(transparent)]
    Connect(#[from] ConnectError),
    #[error("http: {0}")]
    Http(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceKind {
    /// Raw byte passthrough (plain HTTP, WebSocket, SSE, or any TCP protocol).
    Tcp,
    /// The host terminates TLS towards an HTTPS upstream; the peer speaks the
    /// same bytes in plain text over the end-to-end encrypted session.
    Tls,
    /// An HTTP proxy to the internet through the host ("full web").
    /// Requires the `proxy` scope; see [`proxy`].
    Proxy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub name: String,
    /// `host:port` the host connects to.
    pub address: String,
    pub kind: ServiceKind,
    /// TLS server name (`Tls` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
    /// What the operator typed, for display.
    pub target: String,
    /// `Proxy` only: may peers reach the host's loopback and LAN addresses?
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_private: bool,
}

impl ServiceSpec {
    /// Accepts `3000`, `localhost:3000`, `http://host:port`, `https://host:port`,
    /// `ws://`, `wss://` and `tcp://host:port`.
    pub fn parse(name: &str, target: &str) -> Result<Self, HttpError> {
        let name = name.trim();
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(HttpError::InvalidService("names use letters, digits, '-' and '_'".into()));
        }
        let target = target.trim();
        let lowered = target.to_ascii_lowercase();
        if lowered == "proxy" || lowered.starts_with("proxy://") {
            let allow_private = matches!(lowered.trim_start_matches("proxy").trim_start_matches("://"), "lan" | "private");
            return Ok(Self {
                name: name.to_string(),
                address: String::new(),
                kind: ServiceKind::Proxy,
                server_name: None,
                target: target.to_string(),
                allow_private,
            });
        }
        let (scheme, rest) = match target.split_once("://") {
            Some((scheme, rest)) => (scheme.to_ascii_lowercase(), rest),
            None => ("http".to_string(), target),
        };
        let authority = rest.split('/').next().unwrap_or_default();
        let authority = if authority.bytes().all(|b| b.is_ascii_digit()) && !authority.is_empty() {
            format!("127.0.0.1:{authority}")
        } else {
            authority.to_string()
        };
        let (kind, default_port) = match scheme.as_str() {
            "http" | "ws" => (ServiceKind::Tcp, 80),
            "https" | "wss" => (ServiceKind::Tls, 443),
            "tcp" => (ServiceKind::Tcp, 0),
            other => return Err(HttpError::InvalidService(format!("unsupported scheme {other}"))),
        };
        let (host, port) = split_host_port(&authority, default_port)?;
        let address = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        let server_name = (kind == ServiceKind::Tls).then(|| host.clone());
        Ok(Self { name: name.to_string(), address, kind, server_name, target: target.to_string(), allow_private: false })
    }

    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    pub fn from_json(value: &Value) -> Option<Self> {
        serde_json::from_value(value.clone()).ok()
    }

    /// The URL a peer opens through a local forward.
    pub fn local_url(&self, local: SocketAddr) -> String {
        format!("http://{local}/")
    }

    async fn connect(&self) -> Result<Box<dyn Upstream>, HttpError> {
        if self.kind == ServiceKind::Proxy {
            return Err(HttpError::InvalidService("a proxy has no single upstream".into()));
        }
        let tcp = tokio::time::timeout(UPSTREAM_CONNECT_TIMEOUT, TcpStream::connect(&self.address))
            .await
            .map_err(|_| HttpError::Upstream(format!("{} timed out", self.address)))?
            .map_err(|e| HttpError::Upstream(format!("{}: {e}", self.address)))?;
        let _ = tcp.set_nodelay(true);
        match self.kind {
            ServiceKind::Tcp => Ok(Box::new(tcp)),
            ServiceKind::Tls => {
                let name = self.server_name.clone().unwrap_or_else(|| "localhost".into());
                Ok(Box::new(tls::connect(tcp, &name).await.map_err(|e| HttpError::Upstream(e.to_string()))?))
            }
            ServiceKind::Proxy => Err(HttpError::InvalidService("a proxy has no single upstream".into())),
        }
    }
}

fn split_host_port(authority: &str, default_port: u16) -> Result<(String, u16), HttpError> {
    let invalid = || HttpError::InvalidService(format!("invalid address {authority:?}"));
    if authority.is_empty() {
        return Err(invalid());
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, after) = rest.split_once(']').ok_or_else(invalid)?;
        let port = match after.strip_prefix(':') {
            Some(port) => port.parse().map_err(|_| invalid())?,
            None if default_port != 0 => default_port,
            None => return Err(invalid()),
        };
        return Ok((host.to_string(), port));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => Ok((host.to_string(), port.parse().map_err(|_| invalid())?)),
        _ if default_port != 0 && !authority.contains(':') => Ok((authority.to_string(), default_port)),
        _ => Err(invalid()),
    }
}

trait Upstream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Upstream for T {}

/// The host's shared services, editable while sessions run.
#[derive(Clone, Default)]
pub struct ServiceTable(Arc<RwLock<BTreeMap<String, ServiceSpec>>>);

impl ServiceTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_json_map(map: &BTreeMap<String, Value>) -> Self {
        let table = Self::new();
        for value in map.values() {
            if let Some(spec) = ServiceSpec::from_json(value) {
                table.insert(spec);
            }
        }
        table
    }

    pub fn insert(&self, spec: ServiceSpec) {
        self.0.write().unwrap_or_else(|p| p.into_inner()).insert(spec.name.clone(), spec);
    }

    pub fn remove(&self, name: &str) -> bool {
        self.0.write().unwrap_or_else(|p| p.into_inner()).remove(name).is_some()
    }

    pub fn get(&self, name: &str) -> Option<ServiceSpec> {
        self.0.read().unwrap_or_else(|p| p.into_inner()).get(name).cloned()
    }

    pub fn list(&self) -> Vec<ServiceSpec> {
        self.0.read().unwrap_or_else(|p| p.into_inner()).values().cloned().collect()
    }

    /// The service a request without a name goes to: "default", "web", or the
    /// only one registered.
    pub fn default_service(&self) -> Option<ServiceSpec> {
        let services = self.0.read().unwrap_or_else(|p| p.into_inner());
        services
            .get("default")
            .or_else(|| services.get("web"))
            .or_else(|| (services.len() == 1).then(|| services.values().next()).flatten())
            .cloned()
    }
}

/// Stream metadata a peer sends to reach a service.
pub fn stream_metadata(service: &str) -> Value {
    json!({ "kind": "tcp", "service": service })
}

/// Host side: accept service streams on `session` until it closes.
pub async fn serve_streams(session: Session, services: ServiceTable) {
    while let Some(incoming) = session.accept_stream().await {
        tokio::spawn(serve_stream(incoming, services.clone()));
    }
}

/// Is this incoming stream a request for a shared service?
pub fn is_service_stream(incoming: &IncomingStream) -> bool {
    incoming.metadata().get("kind").and_then(Value::as_str) == Some("tcp")
}

/// Host side: connect one service stream to its registered upstream.
pub async fn serve_stream(incoming: IncomingStream, services: ServiceTable) {
    if !incoming.session().permits(autoyou_connect_wire::scope::BROWSER) {
        incoming.reject("this device lacks the browser permission").await;
        return;
    }
    if !is_service_stream(&incoming) {
        incoming.reject("unsupported stream kind").await;
        return;
    }
    let metadata = incoming.metadata().clone();
    let name = metadata.get("service").and_then(Value::as_str).unwrap_or_default();
    let Some(spec) = services.get(name).or_else(|| name.is_empty().then(|| services.default_service()).flatten()) else {
        incoming.reject("unknown service").await;
        return;
    };
    if spec.kind == ServiceKind::Proxy {
        // Zero trust: browsing through the host is its own permission.
        if !incoming.session().permits(autoyou_connect_wire::scope::PROXY) {
            incoming.reject("this device lacks the proxy permission").await;
            return;
        }
        let Ok(stream) = incoming.accept(json!({ "ok": true, "service": spec.name, "kind": "proxy" })).await else { return };
        proxy::serve(stream, spec.allow_private).await;
        return;
    }
    let mut upstream = match spec.connect().await {
        Ok(upstream) => upstream,
        Err(error) => {
            incoming.reject(&error.to_string()).await;
            return;
        }
    };
    let Ok(mut stream) = incoming.accept(json!({ "ok": true, "service": spec.name })).await else { return };
    if let Err(error) = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await {
        tracing::debug!(%error, service = %spec.name, "service stream ended");
    }
}

/// Answers `http_request` envelopes from the service table, in the session.
pub struct HttpEnvelopeHandler(pub ServiceTable);

#[async_trait::async_trait]
impl EnvelopeHandler for HttpEnvelopeHandler {
    fn wants(&self, message_type: MessageType) -> bool {
        message_type == MessageType::HttpRequest
    }
    async fn handle(&self, envelope: Envelope) -> Option<Envelope> {
        answer_envelope(&self.0, &envelope).await
    }
}

/// A running local listener that forwards to a remote service.
pub struct LocalForward {
    pub local_addr: SocketAddr,
    pub service: String,
    task: JoinHandle<()>,
}

impl LocalForward {
    pub fn url(&self) -> String {
        format!("http://{}/", self.local_addr)
    }
    pub fn stop(&self) {
        self.task.abort();
    }
}

impl Drop for LocalForward {
    fn drop(&mut self) {
        self.task.abort();
    }
}

const NOT_SHARED: &str = "The other device isn't sharing this right now. Ask its owner to share it again, then reload this page.";
const NOT_ANSWERING: &str =
    "The other device is connected, but this app isn't answering there. Check that it is running, then reload this page.";

/// What the browser shows when the other device can't open the page. The log keeps the technical reason.
fn unavailable_page(error: &ConnectError) -> &'static str {
    match error {
        ConnectError::Denied(reason) if reason == "unknown service" => NOT_SHARED,
        ConnectError::Denied(reason) if reason.contains("proxy permission") => {
            "This device may not use the other device's internet connection yet. Ask its owner to turn on the Internet permission."
        }
        ConnectError::Denied(reason) if reason.starts_with("upstream unreachable") => NOT_ANSWERING,
        ConnectError::Denied(_) => "The other device didn't open this page. Ask its owner to check what it shares with you.",
        ConnectError::Timeout => "The other device took too long to answer. Check that it's online, then reload this page.",
        _ => "The other device is no longer connected. Reconnect in AutoYou Connect, then open this page again.",
    }
}

/// The same, for a page that this device could not load for the other one.
fn unanswered_page(error: &HttpError) -> &'static str {
    match error {
        HttpError::UnknownService(_) => NOT_SHARED,
        HttpError::Upstream(_) => NOT_ANSWERING,
        HttpError::Http(detail) if detail.starts_with("request body too large") => {
            "That is too large to send from this page. Send it as a file in the chat instead."
        }
        _ => "This page couldn't be loaded from the other device. Reload it to try again.",
    }
}

/// Peer side: listen on `listen` (use port 0 for any free port) and tunnel
/// every accepted connection to `service` on the remote host.
pub async fn forward(session: Session, service: &str, listen: SocketAddr) -> Result<LocalForward, HttpError> {
    let listener = TcpListener::bind(listen).await.map_err(|e| HttpError::Upstream(format!("listen {listen}: {e}")))?;
    let local_addr = listener.local_addr().map_err(|e| HttpError::Upstream(e.to_string()))?;
    let name = service.to_string();
    let task_name = name.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut socket, _) = match listener.accept().await {
                Ok(accepted) => accepted,
                Err(_) => continue,
            };
            if session.is_closed() {
                return;
            }
            let _ = socket.set_nodelay(true);
            let (session, service) = (session.clone(), task_name.clone());
            tokio::spawn(async move {
                match session.open_stream(Lane::Http, stream_metadata(&service)).await {
                    Ok(mut stream) => {
                        let _ = tokio::io::copy_bidirectional(&mut socket, &mut stream).await;
                    }
                    Err(error) => {
                        tracing::info!(%error, %service, "remote service unavailable");
                        use tokio::io::{AsyncReadExt, AsyncWriteExt};
                        // Opening a service may fail before the local HTTP
                        // client has sent anything. An unsolicited response
                        // then looks like protocol corruption to clients such
                        // as hyper. Wait for a bounded request head first.
                        let requested = tokio::time::timeout(Duration::from_secs(2), async {
                            let mut head = Vec::new();
                            let mut chunk = [0u8; 8192];
                            while head.len() < 64 * 1024 {
                                let count = socket.read(&mut chunk).await?;
                                if count == 0 {
                                    return Ok::<_, std::io::Error>(false);
                                }
                                head.extend_from_slice(&chunk[..count]);
                                if head.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                                    return Ok(true);
                                }
                            }
                            Ok(false)
                        })
                        .await;
                        if !matches!(requested, Ok(Ok(true))) {
                            return;
                        }
                        let body = format!("AutoYou Connect: {}\n", unavailable_page(&error));
                        let reply = format!(
                            "HTTP/1.1 502 Bad Gateway\r\ncontent-type: text/plain\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = socket.write_all(reply.as_bytes()).await;
                        // Half-close and drain what the client already sent:
                        // closing with unread request bytes makes the OS send
                        // a reset that destroys the reply before it is read.
                        let _ = socket.shutdown().await;
                        let mut sink = [0u8; 8192];
                        let _ = tokio::time::timeout(Duration::from_secs(2), async {
                            while matches!(socket.read(&mut sink).await, Ok(n) if n > 0) {}
                        })
                        .await;
                    }
                }
            });
        }
    });
    Ok(LocalForward { local_addr, service: name, task })
}

/// Peer side, in process: send one HTTP/1.1 request to a remote service.
pub async fn request(
    session: &Session,
    service: &str,
    request: http::Request<Full<Bytes>>,
) -> Result<http::Response<Bytes>, HttpError> {
    let stream: ConnectStream = session.open_stream(Lane::Http, stream_metadata(service)).await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await.map_err(|e| HttpError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let response = sender.send_request(request).await.map_err(|e| HttpError::Http(e.to_string()))?;
    let (parts, body) = response.into_parts();
    let body = body.collect().await.map_err(|e| HttpError::Http(e.to_string()))?.to_bytes();
    Ok(http::Response::from_parts(parts, body))
}

/// Host side: answer an `http_request` envelope (datachannel_manager format)
/// with an `http_response` envelope. Returns `None` for other envelopes.
pub async fn answer_envelope(services: &ServiceTable, envelope: &Envelope) -> Option<Envelope> {
    if envelope.message_type() != MessageType::HttpRequest {
        return None;
    }
    let request_id = envelope.str_field("request_id").map(str::to_string).unwrap_or_else(|| envelope.header.message_id.clone());
    let response = match envelope_request(services, envelope).await {
        Ok(response) => response,
        Err(error) => {
            tracing::info!(%error, "page request not answered");
            json!({ "status_code": 502, "headers": {"content-type": "text/plain"}, "body": unanswered_page(&error) })
        }
    };
    let mut payload = response;
    payload["request_id"] = json!(request_id);
    payload["compressed"] = json!(false);
    let response = Envelope::new(MessageType::HttpResponse, payload);
    if response.to_vec().is_ok_and(|bytes| bytes.len() <= response.lane().max_payload()) {
        return Some(response);
    }
    Some(Envelope::new(
        MessageType::HttpResponse,
        json!({
            "request_id": request_id, "status_code": 502, "body": "Response too large. Open the app as a stream."
        }),
    ))
}

async fn envelope_request(services: &ServiceTable, envelope: &Envelope) -> Result<Value, HttpError> {
    let payload = &envelope.payload;
    let service = match payload.get("service").and_then(Value::as_str) {
        Some(name) => services.get(name).ok_or_else(|| HttpError::UnknownService(name.into()))?,
        None => services.default_service().ok_or_else(|| HttpError::UnknownService("default".into()))?,
    };
    if service.kind == ServiceKind::Proxy {
        return Err(HttpError::InvalidService("use a stream for the proxy service".into()));
    }
    if payload.get("compressed").and_then(Value::as_bool) == Some(true) {
        return Err(HttpError::Http("compressed request bodies are not supported; use a stream".into()));
    }
    let method = payload.get("method").and_then(Value::as_str).unwrap_or("GET");
    let url = payload.get("url").and_then(Value::as_str).unwrap_or("/");
    // Only the path and query are honoured: the operator chose the upstream.
    let path = match url.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https") => {
            rest.find(['/', '?']).map(|index| &rest[index..]).unwrap_or("/")
        }
        _ => url,
    };
    let path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
    let body = match payload.get("body") {
        Some(Value::String(text)) if payload.get("body_encoding").and_then(Value::as_str) == Some("base64") => {
            STANDARD.decode(text).map_err(|_| HttpError::Http("invalid base64 body".into()))?
        }
        Some(Value::String(text)) => text.as_bytes().to_vec(),
        Some(Value::Null) | None => Vec::new(),
        Some(other) => other.to_string().into_bytes(),
    };
    if body.len() > MAX_ENVELOPE_BODY {
        return Err(HttpError::Http("request body too large for an envelope; use a stream".into()));
    }
    let mut builder = http::Request::builder().method(method).uri(path);
    if let Some(headers) = payload.get("headers").and_then(Value::as_object) {
        for (name, value) in headers {
            let lower = name.to_ascii_lowercase();
            if matches!(lower.as_str(), "host" | "connection" | "content-length" | "transfer-encoding" | "upgrade" | "keep-alive")
            {
                continue;
            }
            if let Some(value) = value.as_str() {
                builder = builder.header(name.as_str(), value);
            }
        }
    }
    let host = service.server_name.clone().unwrap_or_else(|| service.address.clone());
    builder = builder.header(http::header::HOST, host).header(http::header::CONNECTION, "close");
    let request = builder.body(Full::new(Bytes::from(body))).map_err(|e| HttpError::Http(e.to_string()))?;
    let upstream = service.connect().await?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(TokioIo::new(upstream)).await.map_err(|e| HttpError::Http(e.to_string()))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let response = tokio::time::timeout(Duration::from_secs(60), sender.send_request(request))
        .await
        .map_err(|_| HttpError::Upstream("timed out".into()))?
        .map_err(|e| HttpError::Http(e.to_string()))?;
    let status = response.status().as_u16();
    let mut headers = serde_json::Map::new();
    let mut raw_headers = Vec::new();
    for (name, value) in response.headers() {
        let value = String::from_utf8_lossy(value.as_bytes()).into_owned();
        raw_headers.push(json!([name.as_str(), value]));
        headers.insert(name.as_str().to_string(), json!(value));
    }
    let limited = http_body_util::Limited::new(response.into_body(), MAX_ENVELOPE_BODY);
    let bytes = limited.collect().await.map_err(|e| HttpError::Http(e.to_string()))?.to_bytes();
    let (body, encoding) = match std::str::from_utf8(&bytes) {
        Ok(text) => (text.to_string(), "utf8"),
        Err(_) => (STANDARD.encode(&bytes), "base64"),
    };
    Ok(json!({ "status_code": status, "headers": headers, "raw_headers": raw_headers, "body": body, "body_encoding": encoding }))
}
