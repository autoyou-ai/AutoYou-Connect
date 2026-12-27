// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AutoYou Local Pair (Mode 4 — LAN HTTP `/api/autopair_hello` + `/api/autopair`)
//! for both **Client** and **Host (Server)** roles.
//!
//! Security invariants (matching `AutoYou-Server/routers/pairing.py`):
//! - Client NEVER calls `/login` over LAN.
//! - Client refuses non-loopback Normal mode and refuses factory password `autoyou123`.
//! - Host only accepts connections from loopback or private LAN subnets (RFC 1918 / link-local / ULA),
//!   requires CPace (`cpace1`) on unauthenticated LAN requests, and applies sliding-window rate limits.

use crate::autopair::{AutoPairClient, AutoPairClientResult, AutoPairHost, AutoPairHostError, AutoPairSecurityMode};
use crate::http_client::{http_request, is_loopback_host, is_loopback_or_private_ip, parse_url};
use crate::telegram_link::SlidingWindowLimiter;
use autoyou_connect_webrtc::RtcPeerConfig;
use bytes::Bytes;
use http::{Method, Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;

const FACTORY_PASSWORD: &str = "autoyou123";

/// Client-side Local Pair (LAN HTTP `/api/autopair_hello` + `/api/autopair`).
pub struct LocalPairClient;

impl LocalPairClient {
    #[allow(clippy::too_many_arguments)]
    pub async fn pair(
        server_url: &str,
        password: &str,
        totp_code: Option<&str>,
        security_mode: AutoPairSecurityMode,
        client_session_id: &str,
        rtc_cfg: &RtcPeerConfig,
    ) -> Result<AutoPairClientResult, String> {
        let base = server_url.trim().trim_end_matches('/');
        let parsed = parse_url(base)?;
        let is_loopback = is_loopback_host(&parsed.host);

        if !is_loopback && !security_mode.needs_password() {
            return Err("Local Pair refuses unencrypted Normal mode over non-loopback LAN addresses".into());
        }
        if password.trim() == FACTORY_PASSWORD {
            return Err("Local Pair refuses the default factory password; set a unique host password first".into());
        }

        let sid_hdr = if client_session_id.trim().is_empty() { "connect-local-client" } else { client_session_id.trim() };

        let (offer_body, pending) = if security_mode.needs_password() {
            if password.is_empty() {
                return Err("host password is required for Local Pair".into());
            }
            let (hello_cmd, hs) = AutoPairClient::start_hello(password, totp_code, None)?;
            let hello_env = hello_cmd.strip_prefix("/autopair_hello\n").unwrap_or(&hello_cmd);
            let hello_resp = http_request(
                Method::POST,
                &format!("{base}/api/autopair_hello"),
                &[("Content-Type", "text/plain; charset=utf-8"), ("X-AutoYou-Session-Id", sid_hdr)],
                Bytes::from(hello_env.as_bytes().to_vec()),
                Duration::from_secs(15),
                true,
            )
            .await?;
            if !hello_resp.status.is_success() {
                return Err(format!(
                    "Local Pair /api/autopair_hello rejected ({}): {}",
                    hello_resp.status.as_u16(),
                    hello_resp.text()
                ));
            }
            let (offer_cmd, pend) =
                AutoPairClient::finish_hello_and_build_offer(&hello_resp.text(), &hs, password, rtc_cfg).await?;
            let offer_env = offer_cmd.strip_prefix("/autopair\n").unwrap_or(&offer_cmd).to_string();
            (offer_env, pend)
        } else {
            let (offer_cmd, pend) = AutoPairClient::build_direct_offer(security_mode, password, totp_code, rtc_cfg).await?;
            let offer_env = offer_cmd.strip_prefix("/autopair\n").unwrap_or(&offer_cmd).to_string();
            (offer_env, pend)
        };

        let pair_resp = http_request(
            Method::POST,
            &format!("{base}/api/autopair"),
            &[("Content-Type", "text/plain; charset=utf-8"), ("X-AutoYou-Session-Id", sid_hdr)],
            Bytes::from(offer_body.into_bytes()),
            Duration::from_secs(20),
            true,
        )
        .await?;
        if !pair_resp.status.is_success() {
            return Err(format!("Local Pair /api/autopair rejected ({}): {}", pair_resp.status.as_u16(), pair_resp.text()));
        }

        AutoPairClient::complete_answer(&pair_resp.text(), pending, "local_pair", Duration::from_secs(20)).await
    }
}

/// Opt-in Host (Server) Local Pair LAN HTTP listener (`/api/autopair_hello`, `/api/autopair`, `/api/autopair_candidates`).
pub struct LocalPairHost {
    pub local_addr: SocketAddr,
    stop_tx: watch::Sender<bool>,
}

impl LocalPairHost {
    pub async fn start(bind_addr: SocketAddr, autopair_host: Arc<AutoPairHost>) -> Result<Self, String> {
        let listener = TcpListener::bind(bind_addr).await.map_err(|e| format!("Local Pair bind failed: {e}"))?;
        let local_addr = listener.local_addr().map_err(|e| e.to_string())?;
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let limiter = Arc::new(Mutex::new(SlidingWindowLimiter::new(20, Duration::from_secs(600))));

        tokio::spawn(async move {
            loop {
                let accept = tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((socket, peer_addr)) = accept else { continue };
                if !is_loopback_or_private_ip(peer_addr.ip()) {
                    drop(socket);
                    continue;
                }
                let _ = socket.set_nodelay(true);
                let host = autopair_host.clone();
                let lim = limiter.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let (host, lim) = (host.clone(), lim.clone());
                        async move { Ok::<_, Infallible>(handle_lan_http(req, peer_addr, host, lim).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(socket), svc).await;
                });
            }
        });

        Ok(Self { local_addr, stop_tx })
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.local_addr)
    }

    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for LocalPairHost {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn handle_lan_http(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    host: Arc<AutoPairHost>,
    limiter: Arc<Mutex<SlidingWindowLimiter>>,
) -> Response<Full<Bytes>> {
    let path = req.uri().path().to_string();
    let method = req.method().clone();
    if method == Method::GET && path == "/health" {
        return text_resp(StatusCode::OK, "ok");
    }
    if method != Method::POST {
        return text_resp(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
    }

    let ip_key = peer_addr.ip().to_string();
    if !limiter.lock().unwrap_or_else(|p| p.into_inner()).allow(&ip_key) {
        return text_resp(StatusCode::TOO_MANY_REQUESTS, "rate limited");
    }

    let sess_hdr = req
        .headers()
        .get("x-autoyou-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("lan")
        .to_string();
    let sender_key = format!("lan:{ip_key}:{sess_hdr}");

    let body_bytes = match http_body_util::Limited::new(req.into_body(), 256 * 1024).collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => return text_resp(StatusCode::PAYLOAD_TOO_LARGE, "body too large"),
    };
    let raw_body = String::from_utf8_lossy(&body_bytes).trim().to_string();

    // Unauthenticated LAN requests require CPace unless loopback + host explicitly in Normal mode.
    let require_cpace_only = !(peer_addr.ip().is_loopback() && !host.config_snapshot().security_mode.needs_password());

    let command = match path.as_str() {
        "/api/autopair_hello" => {
            if raw_body.starts_with("/autopair_hello") {
                raw_body
            } else {
                format!("/autopair_hello\n{raw_body}")
            }
        }
        "/api/autopair" => {
            if raw_body.starts_with("/autopair") {
                raw_body
            } else {
                format!("/autopair\n{raw_body}")
            }
        }
        "/api/autopair_candidates" => {
            if raw_body.starts_with("/autopair_candidates") {
                raw_body
            } else {
                format!("/autopair_candidates\n{raw_body}")
            }
        }
        _ => return text_resp(StatusCode::NOT_FOUND, "not found"),
    };

    match host.handle_command(&sender_key, &command, "local_pair", require_cpace_only).await {
        Ok(reply) => text_resp(StatusCode::OK, reply),
        Err(AutoPairHostError::RateLimited) => text_resp(StatusCode::TOO_MANY_REQUESTS, "rate limited"),
        Err(AutoPairHostError::AuthFailed(msg)) => text_resp(StatusCode::UNAUTHORIZED, msg),
        Err(AutoPairHostError::BadRequest(msg)) => text_resp(StatusCode::BAD_REQUEST, msg),
        Err(AutoPairHostError::Internal(msg)) => text_resp(StatusCode::INTERNAL_SERVER_ERROR, msg),
    }
}

fn text_resp(status: StatusCode, body: impl Into<String>) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Full::new(Bytes::from(body.into())))
        .unwrap_or_default()
}
