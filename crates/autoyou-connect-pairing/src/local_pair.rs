// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AutoYou Local Pair (Mode 4 — LAN HTTP `/api/autopair_hello` + `/api/autopair`)
//! for both **Client** and **Host (Server)** roles.
//!
//! Security invariants:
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
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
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
                let local = socket.local_addr().ok().filter(|addr| addr.ip().is_loopback() && peer_addr.ip().is_loopback());
                let session = Arc::new(LocalSession { local, checked: Mutex::new(None) });
                let host = autopair_host.clone();
                let mut stopped = stop_rx.clone();
                let lim = limiter.clone();
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
                        let (host, lim, session) = (host.clone(), lim.clone(), session.clone());
                        async move { Ok::<_, Infallible>(handle_lan_http(req, peer_addr, host, lim, session).await) }
                    });
                    let builder = hyper::server::conn::http1::Builder::new();
                    tokio::select! {_=stopped.changed()=>{},_=builder.serve_connection(TokioIo::new(socket),svc)=>{}}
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

// Older desktop clients check the password before sending their offer on
// localhost. Never issue a login cookie or grant access from this check.
// Only the next encrypted request on this socket may use their single-step
// format. The host must still verify that offer and any required code.
struct LocalSession {
    local: Option<SocketAddr>,
    checked: Mutex<Option<Instant>>,
}

impl LocalSession {
    fn take_check(&self) -> Option<Instant> {
        self.checked.lock().unwrap_or_else(|p| p.into_inner()).take()
    }

    fn accepts_legacy_offer(&self, checked: Option<Instant>, path: &str, command: &str) -> bool {
        self.local.is_some()
            && path == "/api/autopair"
            && checked.is_some_and(|at| at.elapsed() < Duration::from_secs(30))
            && crate::pake::is_pake_request(crate::autopair::strip_command_prefix(command, crate::autopair::AUTOPAIR_PREFIX))
    }

    fn accepts_form(&self, headers: &http::HeaderMap) -> bool {
        let Some(addr) = self.local else { return false };
        let Some(authority) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else { return false };
        (authority == addr.to_string() || authority == format!("localhost:{}", addr.port()))
            && headers.get(header::ORIGIN).is_some_and(|v| v == format!("http://{authority}").as_str())
            && headers.get(header::CONTENT_TYPE).is_some_and(|v| v == "application/x-www-form-urlencoded")
    }

    fn check_password(&self, host: &AutoPairHost, body: &[u8]) -> Response<Full<Bytes>> {
        let cfg = host.config_snapshot();
        let valid = body
            .strip_prefix(b"password=")
            .and_then(|value| value.strip_suffix(b"&terms_accepted=1"))
            .filter(|value| !value.contains(&b'&'))
            .and_then(crate::http_client::decode_form_value)
            .is_some_and(|value| bool::from(value.as_slice().ct_eq(cfg.password.as_bytes())));
        if !cfg.security_mode.needs_password() || cfg.password.is_empty() || !valid {
            return text_resp(StatusCode::UNAUTHORIZED, "password rejected");
        }
        *self.checked.lock().unwrap_or_else(|p| p.into_inner()) = Some(Instant::now());
        text_resp(StatusCode::OK, r#"{"success":true,"pairing_required":true}"#)
    }
}

async fn handle_lan_http(
    req: Request<Incoming>,
    peer_addr: SocketAddr,
    host: Arc<AutoPairHost>,
    limiter: Arc<Mutex<SlidingWindowLimiter>>,
    session: Arc<LocalSession>,
) -> Response<Full<Bytes>> {
    let checked = session.take_check();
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

    if path == "/login" {
        if !session.accepts_form(req.headers()) {
            return text_resp(StatusCode::NOT_FOUND, "not found");
        }
        let form = http_body_util::Limited::new(req.into_body(), 4096).collect();
        return match tokio::time::timeout(Duration::from_secs(5), form).await {
            Ok(Ok(data)) => session.check_password(&host, &data.to_bytes()),
            _ => text_resp(StatusCode::BAD_REQUEST, "invalid form"),
        };
    }
    let sess_hdr: String = req
        .headers()
        .get("x-autoyou-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic() && b != b'|'))
        .unwrap_or("lan")
        .to_string();
    let sender_key = format!("lan:{ip_key}|{sess_hdr}");

    let body_bytes = match http_body_util::Limited::new(req.into_body(), 256 * 1024).collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => return text_resp(StatusCode::PAYLOAD_TOO_LARGE, "body too large"),
    };
    let raw_body = String::from_utf8_lossy(&body_bytes).trim().to_string();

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

    let legacy_offer = session.accepts_legacy_offer(checked, &path, &command);
    let require_cpace_only = session.local.is_none() || (host.config_snapshot().security_mode.needs_password() && !legacy_offer);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::autopair::AutoPairHostConfig;
    use zeroize::Zeroizing;

    fn local_session() -> LocalSession {
        LocalSession { local: Some("127.0.0.1:8001".parse().unwrap()), checked: Mutex::new(None) }
    }

    #[test]
    fn password_form_requires_matching_loopback_authority_origin_and_type() {
        let local = local_session();
        let lan = LocalSession { local: None, checked: Mutex::new(None) };
        let mut headers = http::HeaderMap::new();
        headers.insert(header::HOST, "127.0.0.1:8001".parse().unwrap());
        headers.insert(header::CONTENT_TYPE, "application/x-www-form-urlencoded".parse().unwrap());
        assert!(!local.accepts_form(&headers));
        headers.insert(header::ORIGIN, "http://127.0.0.1:8001".parse().unwrap());
        assert!(local.accepts_form(&headers));
        assert!(!lan.accepts_form(&headers));
        headers.insert(header::ORIGIN, "http://example.invalid:8001".parse().unwrap());
        assert!(!local.accepts_form(&headers));
        headers.insert(header::HOST, "example.invalid:8001".parse().unwrap());
        assert!(!local.accepts_form(&headers));
        headers.insert(header::HOST, "localhost:8001".parse().unwrap());
        headers.insert(header::ORIGIN, "http://localhost:8001".parse().unwrap());
        assert!(local.accepts_form(&headers));
        headers.insert(header::CONTENT_TYPE, "text/plain".parse().unwrap());
        assert!(!local.accepts_form(&headers));
    }

    #[test]
    fn local_preflight_is_single_use_socket_bound_and_never_a_login() {
        let (host, _rx) =
            AutoPairHost::new(AutoPairHostConfig { password: Zeroizing::new("test+pw abc%".to_owned()), ..Default::default() });
        let session = local_session();
        let path = "/api/autopair";
        let command = "/autopair pake1:example";
        for bad in [b"password=wrong&terms_accepted=1".as_slice(), b"password=test%2Bpw+abc%25"] {
            assert_eq!(session.check_password(&host, bad).status(), StatusCode::UNAUTHORIZED);
            assert!(session.take_check().is_none());
        }
        for bad in [
            b"password=test%2Bpw+abc%&terms_accepted=1".as_slice(),
            b"password=test%2Bpw+abc%25&extra=1&terms_accepted=1",
            b"password=test+pw+abc%25&terms_accepted=1",
        ] {
            assert_eq!(session.check_password(&host, bad).status(), StatusCode::UNAUTHORIZED);
            assert!(session.take_check().is_none());
        }
        let android = session.check_password(&host, b"password=test%2Bpw%20abc%25&terms_accepted=1");
        assert_eq!(android.status(), StatusCode::OK);
        assert!(session.take_check().is_some());
        let res = session.check_password(&host, b"password=test%2Bpw+abc%25&terms_accepted=1");
        assert_eq!(res.status(), StatusCode::OK);
        assert!(!res.headers().contains_key(header::SET_COOKIE));
        assert!(local_session().take_check().is_none());
        let checked = session.take_check();
        assert!(session.accepts_legacy_offer(checked, path, command));
        assert!(!session.accepts_legacy_offer(session.take_check(), path, command));
        assert!(!session.accepts_legacy_offer(checked, "/api/autopair_hello", command));
        assert!(!session.accepts_legacy_offer(checked, path, "/autopair plain"));
        assert!(!session.accepts_legacy_offer(Instant::now().checked_sub(Duration::from_secs(31)), path, command));
    }
}
