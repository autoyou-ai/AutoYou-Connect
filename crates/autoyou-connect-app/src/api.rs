// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The UI's command surface. The desktop app calls it through Tauri IPC;
//! mobile apps call it through UniFFI (`AppEngine::call`); the CLI and browser
//! call it over the loopback dashboard.

use crate::engine::{ApiError, Engine, MY_SPACE, NEEDS_HOST_ROLE, NEEDS_JOIN_ROLE};
use crate::server_client::{inspect_server_input, parse_ice_servers};
use crate::settings::normalize_role;
use autoyou_connect::{
    ConnectError, ConnectTicket, Credentials, SecurityMode,
    wire::{ProtocolError, auth::KdfParams, call::CallEvent, scope},
};
use autoyou_connect_pairing::autopair::{AutoPairSecurityMode, SecurityTier};
use autoyou_connect_pairing::peer_link::{COMMAND_OFFER as PEER_COMMAND_OFFER, inspect_peer_link_input};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

impl From<autoyou_connect::http::HttpError> for ApiError {
    fn from(error: autoyou_connect::http::HttpError) -> Self {
        use autoyou_connect::http::HttpError;
        if let HttpError::InvalidService(detail) = &error {
            tracing::debug!(%error, "app name or address not accepted");
            return Self::new(
                "app",
                if detail.starts_with("names use") {
                    "Use only letters, numbers, - and _ in the name, up to 64 characters."
                } else {
                    "That address doesn't look right. Use the address you open the app with, or just its port, such as 3000."
                },
            );
        }
        let message = match &error {
            HttpError::Connect(_) => "The other device isn't reachable right now. Reconnect, then try again.",
            HttpError::UnknownService(_) => "That app is no longer shared. Share it again, then try again.",
            _ => "Couldn't open this app on your device. Try again.",
        };
        Self::logged("app", message, error)
    }
}

const PASTE_AN_INVITE: &str =
    "Paste an invite link, an AutoYou server invite (it starts with /otp), or a server address that starts with https://.";

fn text(body: &Value, key: &str) -> String {
    body.get(key).and_then(Value::as_str).unwrap_or_default().trim().to_string()
}

fn opt_text(body: &Value, key: &str) -> Option<String> {
    body.get(key).and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
}

fn credentials(body: &Value) -> Credentials {
    let password = text(body, "password");
    let raw_code = text(body, "code");
    let mut credentials = if password.is_empty() { Credentials::none() } else { Credentials::password(&password) };
    if !raw_code.is_empty() {
        // Keep alphanumeric OTPs intact for AutoYou-Server `/otp`, while stripping spaces for TOTP.
        let cleaned = raw_code.replace(' ', "");
        credentials = credentials.with_totp(&cleaned);
    }
    credentials
}

fn session(body: &Value) -> Result<u64, ApiError> {
    body.get("session")
        .and_then(Value::as_u64)
        .ok_or_else(|| ApiError::invalid("That connection is no longer open. Reconnect, then try again."))
}

/// Run one UI command.
pub async fn dispatch(engine: &Arc<Engine>, command: &str, body: &Value) -> Result<Value, ApiError> {
    // The combined networking and pairing future is large. Keep it off the
    // caller's stack, including on mobile and small Tokio worker stacks.
    Box::pin(dispatch_inner(engine, command, body)).await
}

async fn dispatch_inner(engine: &Arc<Engine>, command: &str, body: &Value) -> Result<Value, ApiError> {
    let node = &engine.node;
    match command {
        "state" => Ok(engine.state()),
        // For the local call page only. The dashboard requires its per-run token.
        "call-settings" => crate::call_settings::configure(engine, body),
        "call-servers" => {
            if engine.pairing.loopback_only {
                return Ok(json!([]));
            }
            Ok(json!(autoyou_connect_webrtc::ice::for_profile(Some(&engine.state_dir)).map_err(ApiError::invalid)?))
        }
        "messages" => Ok(engine.messages(&text(body, "conversation"))),
        "transfers" => {
            let conv = opt_text(body, "conversation");
            Ok(engine.transfers_list(conv.as_deref()))
        }
        "cancel-transfer" => Ok(json!({"cancelled": engine.cancel_transfer(&text(body, "id"))})),
        "send-file" => {
            let conv = text(body, "conversation");
            if conv.is_empty() {
                return Err(ApiError::invalid("Choose who to send it to first."));
            }
            let filename = opt_text(body, "filename");
            let mime = opt_text(body, "mime");
            let kind = opt_text(body, "kind");
            let caption = text(body, "caption");
            let duration_ms = body.get("duration_ms").and_then(Value::as_u64);
            if let Some(path_str) = opt_text(body, "path") {
                return engine.send_file_path(&conv, PathBuf::from(path_str), filename, mime, kind, caption, duration_ms).await;
            }
            let b64_data =
                body.get("data_b64").and_then(Value::as_str).ok_or_else(|| ApiError::invalid("Choose a file to send."))?;
            let bytes = STANDARD
                .decode(b64_data.trim())
                .map_err(|_| ApiError::invalid("That file couldn't be read. Choose it again."))?;
            let fname = filename.unwrap_or_else(|| "attachment".into());
            engine.send_file_bytes(&conv, &fname, &bytes, mime, kind, caption, duration_ms).await
        }
        "export-file" => {
            let id = text(body, "id");
            let target = opt_text(body, "directory")
                .map(PathBuf::from)
                .or_else(default_downloads_dir)
                .ok_or_else(|| ApiError::invalid("Couldn't find a Downloads folder on this device."))?;
            let saved = engine.transfers.export_to(&id, &target).await?;
            // In the App Sandbox, ~/Downloads is a link out of the app's
            // container; show people the real folder.
            let shown = tokio::fs::canonicalize(&saved).await.unwrap_or(saved);
            Ok(json!({"path": shown.display().to_string()}))
        }
        "role" => engine.set_role(&text(body, "role")),
        "onboard" => {
            let name = text(body, "name");
            if !name.is_empty() {
                node.host().set_name(&name)?;
            }
            if let Some(role) = opt_text(body, "role")
                && normalize_role(&role).is_some()
            {
                let _ = engine.set_role(&role);
            }
            engine.update_settings(|s| s.onboarded = true)?;
            engine.announce_name();
            Ok(engine.state())
        }
        "rename" => {
            node.host().set_name(&text(body, "name"))?;
            engine.announce_name();
            Ok(json!({}))
        }
        "cancel-invites" => {
            node.host().cancel_invitations();
            Ok(json!({}))
        }
        "invite" => {
            if !engine.settings().accepts_incoming() {
                return Err(ApiError::invalid(NEEDS_HOST_ROLE));
            }
            if body.get("reset").and_then(Value::as_bool) == Some(true) {
                node.host().rotate_link(None)?;
            }
            node.wait_online(Duration::from_secs(5)).await;
            let minutes = body.get("minutes").and_then(Value::as_u64).unwrap_or(10).clamp(1, 7 * 24 * 60);
            let mut ticket = node.ticket_struct(Some(Duration::from_secs(minutes * 60)))?;
            if body.get("include_pap").and_then(Value::as_bool) != Some(false) {
                ticket.pap = engine.pap.ticket_metadata();
            }
            let link = ticket.link().map_err(|e| ApiError::logged("invalid", "Couldn't make an invite link. Try again.", e))?;
            Ok(json!({
                "link": link, "qr": crate::qr::svg(&link), "expires_at_ms": ticket.expires_at_ms,
                "mode": ticket.security, "single_use": ticket.security == SecurityMode::Invite,
                "needs_password": ticket.security.needs_password(), "needs_code": ticket.security.needs_totp(),
                "pap": ticket.pap,
            }))
        }
        "preview" => preview(engine, &text(body, "link")),
        "join" => engine.join(&text(body, "link"), &credentials(body)).await,
        "reconnect" => engine.reconnect(&text(body, "id"), &credentials(body)).await,
        "disconnect" => engine.pause(&text(body, "id")).map(|_| json!({})),
        "leave" => engine.leave(&text(body, "id")).map(|_| json!({})),
        "chat" => engine.chat(&text(body, "conversation"), body.get("text").and_then(Value::as_str).unwrap_or_default()).await,
        "call" => {
            let event: CallEvent = serde_json::from_value(body.get("event").cloned().unwrap_or(Value::Null))
                .map_err(|_| ApiError::invalid("That didn't work. Hang up, then call again."))?;
            engine.call(session(body)?, event).await.map(|_| json!({}))
        }
        "open-app" => engine.open_app(&text(body, "conversation"), &text(body, "app")).await.map(|url| json!({"url": url})),
        "share" => {
            let spec = node.share(&text(body, "name"), &text(body, "target"))?;
            engine.notify_peer_shared_apps();
            Ok(json!({"name": spec.name, "target":spec.target}))
        }
        "unshare" => {
            let removed = node.unshare(&text(body, "name"))?;
            engine.notify_peer_shared_apps();
            Ok(json!({"removed": removed}))
        }
        "share-internet" => {
            let lan = body.get("lan").and_then(Value::as_bool).unwrap_or(false);
            if body.get("enabled").and_then(Value::as_bool) == Some(false) {
                node.unshare("internet")?;
                engine.notify_peer_shared_apps();
                return Ok(json!({}));
            }
            node.share_proxy("internet", lan)?;
            engine.notify_peer_shared_apps();
            Ok(json!({}))
        }
        "detect-apps" => {
            let exclude = engine.own_ports.lock().map(|p| p.clone()).unwrap_or_default();
            let shared: Vec<String> = node.services().list().into_iter().map(|s| s.target).collect();
            let apps: Vec<Value> = crate::discover::detect(&exclude)
                .await
                .into_iter()
                .map(|app| {
                    let already = shared.iter().any(|t| t.ends_with(&format!(":{}", app.port)) || t == &app.port.to_string());
                    json!({"port": app.port, "target": app.target, "title": app.title, "https": app.https, "shared": already})
                })
                .collect();
            Ok(json!(apps))
        }
        "authenticator-begin" | "authenticator-confirm" | "authenticator-check" | "authenticator-cancel" => {
            crate::authenticator::command(engine, command, body)
        }
        "security" => {
            let mode: SecurityMode = text(body, "mode").parse().map_err(|_| ApiError::invalid("Choose who can join."))?;
            let password = text(body, "password");
            // A password typed for another choice is not on screen any more, so it must not be used.
            let password = (mode.needs_password() && !password.is_empty()).then_some(password);
            if password.as_ref().is_some_and(|p| p.chars().count() < 8) {
                return Err(ApiError::invalid("Use a password of at least 8 characters."));
            }
            if mode.needs_totp() {
                crate::authenticator::require_verified(engine)?;
            }
            node.host().set_security(mode, password.as_deref(), true, KdfParams::default()).map_err(|e| match e {
                // Here the missing password is this device's own, not the other device's.
                ConnectError::PasswordRequired => {
                    ApiError::new("password_required", "Set a password of at least 8 characters first.")
                }
                other => other.into(),
            })?;
            engine.pairing.adopt_sharing_password(mode.needs_totp(), password.as_deref(), None)?;
            if let Some(every) = body.get("every_session").and_then(Value::as_bool) {
                node.host().set_password_every_session(every && mode.needs_password())?;
            }
            Ok(json!({}))
        }
        "space" => engine.set_space(body.get("enabled").and_then(Value::as_bool).unwrap_or(false)).map(|_| json!({})),
        "revoke" => {
            let id = text(body, "id");
            engine.library.remove_access(Some(&id))?;
            if let Some((_, peer)) = node.host().peers().into_iter().find(|(peer, _)| peer == &id) {
                engine.pap.record_peer_binding(&id, peer.name.as_deref().unwrap_or("Device"), "connect", vec![]);
            }
            engine.pap.revoke_peer(&id);
            engine.close_visitor(&id);
            Ok(json!({"removed": node.host().revoke(&id)?}))
        }
        "rename-peer" => engine.rename_member(&text(body, "id"), &text(body, "name")).map(|_| json!({})),
        "permissions" => {
            let wanted: Vec<String> = body
                .get("permissions")
                .and_then(Value::as_array)
                .map(|list| list.iter().filter_map(Value::as_str).map(str::to_string).collect())
                .unwrap_or_default();
            let mut scopes: Vec<String> =
                wanted.into_iter().filter(|s| scope::CONNECT_ALL.contains(&s.as_str()) && s != scope::PEER).collect();
            scopes.push(scope::PEER.into());
            let id = text(body, "id");
            if let Some(num) = body.get("pairing_session").and_then(Value::as_u64) {
                engine.set_pairing_permissions(&id, num, scopes)?;
            } else if id.is_empty() {
                node.host().set_default_scopes(&scopes)?;
            } else {
                if !scopes.iter().any(|s| s == scope::PAP) {
                    engine.library.remove_access(Some(&id))?;
                }
                node.host().set_peer_scopes(&id, &scopes)?;
            }
            Ok(json!({}))
        }
        "close-visitor" => {
            engine.close_visitor(&text(body, "id"));
            Ok(json!({}))
        }
        "settings" => {
            let before = engine.settings();
            let network = body
                .get("network")
                .map(|v| {
                    let value = v.as_str().unwrap_or_default().trim();
                    if !matches!(value, "direct" | "quic" | "public" | "loopback") && !value.starts_with("https://") {
                        return Err(ApiError::invalid("Choose a network or enter an HTTPS relay address."));
                    }
                    value.parse::<autoyou_connect::NetworkMode>().map_err(ApiError::invalid)?;
                    Ok(value.to_string())
                })
                .transpose()?;
            let helpers = body.get("ice_servers").map(|v| {
                let mut urls: Vec<String> = serde_json::from_value(v.clone()).map_err(|_| ApiError::invalid("Check the call helper addresses."))?;
                for url in &mut urls {
                    *url = url.trim().to_string();
                }
                crate::settings::check_ice_urls(&urls).map_err(ApiError::invalid)?;
                if urls.iter().any(|url| !url.starts_with("stun:")) {
                    return Err(ApiError::invalid("Only public discovery addresses go here. Ask the person running your relay for private call settings."));
                }
                Ok(urls)
            }).transpose()?;
            if helpers.is_some() && (crate::call_settings::managed() || crate::call_settings::imported(engine)) {
                return Err(ApiError::invalid("Private call settings are in use."));
            }
            if let Some(role) = body.get("role").and_then(Value::as_str) {
                engine.set_role(role)?;
            }
            let after = engine.update_settings(|s| {
                if let Some(network) = network {
                    s.network = network;
                }
                if let Some(servers) = helpers {
                    s.ice_servers = servers;
                }
            })?;
            let ice_val = Value::Array(after.ice_servers.iter().map(|u| json!(u)).collect());
            engine.pairing.sync_host_identity(&engine.my_name(), parse_ice_servers(Some(&ice_val)));
            Ok(json!({"restart_required": before.network != after.network}))
        }
        // ---------- Multi-Mode Pairing Suite (DTLS 1.3 Client & Host) ----------
        "pairing-status" => Ok(engine.pairing.status().await),
        "pairing-config" => {
            let mode = AutoPairSecurityMode::parse_str(&text(body, "security_mode"));
            let pw = opt_text(body, "password");
            if body.get("totp_secret").is_some() {
                return Err(ApiError::invalid("Use Set up authenticator to verify a new key."));
            }
            if mode.needs_totp() {
                crate::authenticator::require_verified(engine)?;
            }
            if pw.as_ref().is_some_and(|p| p.chars().count() < 8 || p.len() > 1024) {
                return Err(ApiError::invalid("Use a password of at least 8 characters."));
            }
            if mode.needs_password() && pw.is_none() && !engine.pairing.has_password() {
                return Err(ApiError::invalid("Set a password of at least 8 characters first."));
            }
            engine.pairing.sync_host_security(mode, pw.as_deref(), None)?;
            Ok(engine.pairing.status().await)
        }
        "autopair-host-handle" => {
            if !engine.settings().accepts_incoming() {
                return Err(ApiError::invalid(NEEDS_HOST_ROLE));
            }
            let reply = engine.pairing.autopair_host_handle(&text(body, "command"), &text(body, "sender")).await?;
            Ok(json!({"reply": reply}))
        }
        "autopair-client-hello" => {
            if !engine.settings().joins_outgoing() {
                return Err(ApiError::invalid(NEEDS_JOIN_ROLE));
            }
            let cmd = engine.pairing.autopair_client_hello(&text(body, "password"), opt_text(body, "code").as_deref()).await?;
            Ok(json!({"command": cmd}))
        }
        "autopair-client-offer" => {
            if !engine.settings().joins_outgoing() {
                return Err(ApiError::invalid(NEEDS_JOIN_ROLE));
            }
            let mode = AutoPairSecurityMode::parse_str(&text(body, "security_mode"));
            let ice = engine.settings().ice_servers;
            // The dashboard may have been reopened since an unfinished exchange.
            if mode == AutoPairSecurityMode::Normal && body.get("start_direct") == Some(&Value::Bool(true)) {
                engine.pairing.autopair_client_cancel().await;
            }
            let cmd = engine
                .pairing
                .autopair_client_offer(
                    opt_text(body, "hello_answer").as_deref(),
                    mode,
                    &text(body, "password"),
                    opt_text(body, "code").as_deref(),
                    &ice,
                )
                .await?;
            Ok(json!({"command": cmd}))
        }
        "autopair-client-cancel" => {
            engine.pairing.autopair_client_cancel().await;
            Ok(json!({}))
        }
        "autopair-client-complete" => {
            if !engine.settings().joins_outgoing() {
                return Err(ApiError::invalid(NEEDS_JOIN_ROLE));
            }
            let res = engine.pairing.autopair_client_complete(&text(body, "answer")).await?;
            engine.attach_paired_client_session(res, "autopair://manual".into()).await
        }
        "peer-link-key" => {
            let regen = body.get("regenerate").and_then(Value::as_bool).unwrap_or(false);
            engine.pairing.peer_link_key(regen, opt_text(body, "key").as_deref())
        }
        "peer-link-accept" => {
            let msg = opt_text(body, "message").or_else(|| opt_text(body, "link")).unwrap_or_default();
            let auth = opt_text(body, "authenticator").or_else(|| opt_text(body, "password")).or_else(|| opt_text(body, "key"));
            let ice = engine.settings().ice_servers;
            let res = engine.pairing.peer_link_accept(&msg, auth.as_deref(), &ice).await?;
            engine.emit(json!({"type": "state"}));
            Ok(res)
        }
        "peer-link-offer" => {
            let auth = opt_text(body, "authenticator").or_else(|| opt_text(body, "key"));
            let ice = engine.settings().ice_servers;
            let res = engine.pairing.peer_link_offer(auth.as_deref(), &ice).await?;
            engine.emit(json!({"type": "state"}));
            Ok(res)
        }
        "peer-link-complete" => {
            let ans = opt_text(body, "answer").or_else(|| opt_text(body, "message")).unwrap_or_default();
            let res = engine.pairing.peer_link_complete(&ans).await?;
            engine.attach_paired_client_session(res, "peer-link://direct".into()).await
        }
        "local-pair-decide" => Ok(
            json!({"decided":engine.pairing.decide_local(&text(body,"id"),body["approve"]==true && engine.settings().accepts_incoming())}),
        ),
        "local-pair-host" => {
            let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            if enabled && !engine.settings().accepts_incoming() {
                return Err(ApiError::invalid(NEEDS_HOST_ROLE));
            }
            let out = engine.pairing.configure_local_host(enabled, opt_text(body, "bind").as_deref()).await?;
            engine.emit(json!({"type": "state"}));
            Ok(out)
        }
        "local-pair-connect" => {
            if !engine.settings().joins_outgoing() {
                return Err(ApiError::invalid(NEEDS_JOIN_ROLE));
            }
            let url = text(body, "url");
            let mode = AutoPairSecurityMode::parse_str(&text(body, "security_mode"));
            let ice = engine.settings().ice_servers;
            let client_id = format!("connect-{}", crate::engine::short_id(&engine.node.endpoint_id()));
            let res = engine
                .pairing
                .local_pair_connect(&url, &text(body, "password"), opt_text(body, "code").as_deref(), mode, &client_id, &ice)
                .await?;
            engine.attach_paired_client_session(res, url).await
        }
        "telegram-host-configure" => {
            let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            if enabled && !engine.settings().accepts_incoming() {
                return Err(ApiError::invalid(NEEDS_HOST_ROLE));
            }
            let out = engine
                .pairing
                .configure_telegram_host(
                    enabled,
                    opt_text(body, "bot_token").as_deref(),
                    body.get("api_base").and_then(Value::as_str),
                    body.get("allow_new_devices").and_then(Value::as_bool),
                )
                .await?;
            engine.emit(json!({"type": "state"}));
            Ok(out)
        }
        "telegram-host-revoke" => Ok(json!({"removed": engine.pairing.telegram_host_revoke(&text(body, "bot")).await?})),
        "telegram-host-policy" => {
            let out = engine
                .pairing
                .telegram_host_policy(opt_text(body, "policy").as_deref(), opt_text(body, "add").as_deref())
                .await?;
            engine.emit(json!({"type": "state"}));
            Ok(out)
        }
        "telegram-host-approve" | "telegram-host-dismiss" => {
            engine.pairing.telegram_host_decide(&text(body, "bot"), command == "telegram-host-approve").await?;
            engine.emit(json!({"type": "state"}));
            Ok(json!({"ok": true}))
        }
        "telegram-client-ping" => {
            let pong = engine
                .pairing
                .telegram_client_ping(
                    opt_text(body, "device_bot_token").as_deref(),
                    opt_text(body, "target_bot").as_deref(),
                    opt_text(body, "api_base").as_deref(),
                )
                .await?;
            Ok(serde_json::to_value(pong).unwrap_or(Value::Null))
        }
        "telegram-client-connect" => {
            if !engine.settings().joins_outgoing() {
                return Err(ApiError::invalid(NEEDS_JOIN_ROLE));
            }
            let mode = AutoPairSecurityMode::parse_str(&text(body, "security_mode"));
            let tier = if text(body, "tier").eq_ignore_ascii_case("b") || text(body, "tier").eq_ignore_ascii_case("tier_b") {
                SecurityTier::TierB
            } else {
                SecurityTier::TierA
            };
            let target = opt_text(body, "target_bot");
            let ice = engine.settings().ice_servers;
            let res = engine
                .pairing
                .telegram_client_connect(
                    opt_text(body, "device_bot_token").as_deref(),
                    target.as_deref(),
                    opt_text(body, "api_base").as_deref(),
                    &text(body, "password"),
                    opt_text(body, "code").as_deref(),
                    mode,
                    tier,
                    &ice,
                )
                .await?;
            let url = format!("telegram://@{}", target.unwrap_or_else(|| "host".into()));
            engine.attach_paired_client_session(res, url).await
        }
        "cloud-oauth-providers" => engine.pairing.cloud_oauth_providers().await,
        "cloud-oauth-start" => {
            let provider = opt_text(body, "provider").unwrap_or_else(|| "google".into());
            engine.pairing.cloud_oauth_start(&provider, opt_text(body, "base_url").as_deref(), engine.my_name()).await
        }
        "cloud-oauth-exchange" => {
            let res = engine
                .pairing
                .cloud_oauth_exchange(&text(body, "auth_code"), &text(body, "code_verifier"), &engine.my_name())
                .await?;
            engine.emit(json!({"type": "state"}));
            Ok(res)
        }
        "cloud-logout" => {
            engine.pairing.cloud_logout().await?;
            engine.emit(json!({"type": "state"}));
            Ok(json!({}))
        }
        "cloud-devices" => engine.pairing.cloud_devices().await,
        "cloud-shared-devices" => engine.pairing.cloud_shared_devices().await,
        "cloud-subscription" => engine.pairing.cloud_subscription().await,
        "cloud-host-configure" => {
            let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            if enabled && !engine.settings().accepts_incoming() {
                return Err(ApiError::invalid(NEEDS_HOST_ROLE));
            }
            let out = engine
                .pairing
                .configure_cloud_host(
                    enabled,
                    opt_text(body, "base_url").as_deref(),
                    opt_text(body, "server_id").as_deref(),
                    opt_text(body, "server_token").as_deref(),
                )
                .await?;
            engine.emit(json!({"type": "state"}));
            Ok(out)
        }
        "cloud-pair-connect" => {
            if !engine.settings().joins_outgoing() {
                return Err(ApiError::invalid(NEEDS_JOIN_ROLE));
            }
            let sid = text(body, "server_device_id");
            let mode = AutoPairSecurityMode::parse_str(&text(body, "security_mode"));
            let tier = if text(body, "tier").eq_ignore_ascii_case("b") || text(body, "tier").eq_ignore_ascii_case("tier_b") {
                SecurityTier::TierB
            } else {
                SecurityTier::TierA
            };
            let ice = engine.settings().ice_servers;
            let res = engine
                .pairing
                .cloud_pair_connect(
                    &sid,
                    &text(body, "password"),
                    opt_text(body, "code").as_deref(),
                    opt_text(body, "grant_id").as_deref(),
                    mode,
                    tier,
                    &ice,
                )
                .await?;
            engine.attach_paired_client_session(res, format!("cloud://{sid}")).await
        }
        #[cfg(target_os = "android")]
        "ble-host-configure" | "ble-scan" | "ble-pair-connect" => {
            Err(ApiError::invalid("Bluetooth Pair isn't available in this Android app. Use an invitation or Local Pair."))
        }
        #[cfg(not(target_os = "android"))]
        "ble-host-configure" => {
            let enabled = body.get("enabled").and_then(Value::as_bool).unwrap_or(true);
            if enabled && !engine.settings().accepts_incoming() {
                return Err(ApiError::invalid(NEEDS_HOST_ROLE));
            }
            let out = engine.pairing.configure_ble_host(enabled, opt_text(body, "name").as_deref()).await?;
            engine.emit(json!({"type": "state"}));
            Ok(out)
        }
        #[cfg(not(target_os = "android"))]
        "ble-scan" => {
            let secs = body.get("seconds").and_then(Value::as_u64).unwrap_or(4);
            let targets = engine.pairing.ble_scan(secs).await?;
            Ok(json!({"targets": targets}))
        }
        "ble-forget-target" => Ok(json!({"removed": engine.pairing.ble_forget_target(&text(body, "address"))?})),
        #[cfg(not(target_os = "android"))]
        "ble-pair-connect" => {
            if !engine.settings().joins_outgoing() {
                return Err(ApiError::invalid(NEEDS_JOIN_ROLE));
            }
            let target_id = text(body, "target_id");
            let target_name = opt_text(body, "target_name").unwrap_or_else(|| target_id.clone());
            let mode = AutoPairSecurityMode::parse_str(&text(body, "security_mode"));
            let tier = if text(body, "tier").eq_ignore_ascii_case("b") || text(body, "tier").eq_ignore_ascii_case("tier_b") {
                SecurityTier::TierB
            } else {
                SecurityTier::TierA
            };
            let ice = engine.settings().ice_servers;
            let client_id = format!("connect-{}", crate::engine::short_id(&engine.node.endpoint_id()));
            let res = engine
                .pairing
                .ble_pair_connect(
                    &target_id,
                    &target_name,
                    &client_id,
                    &text(body, "password"),
                    opt_text(body, "code").as_deref(),
                    mode,
                    tier,
                    &ice,
                )
                .await?;
            engine.attach_paired_client_session(res, format!("ble://{target_id}")).await
        }
        "conversation-session" => {
            let conversation = text(body, "conversation");
            Ok(
                json!({"session": if conversation == MY_SPACE { None } else { engine.session_for(&conversation).map(|(id, _)| id) }}),
            )
        }
        // ---------- Personal Agent Protocol (Poppy v1.0) & Offline Pairing ----------
        "personal-agent" => engine.agent_api(body).await,
        "pap-local-settings" => Ok(json!({"model":engine.pap.local_model()})),
        "pap-local-options" => {
            let model: crate::local_model::Model =
                serde_json::from_value(body["model"].clone()).map_err(|_| ApiError::invalid("Choose a local model."))?;
            model.controls().await
        }
        "pap-local-models" => {
            let port = body["port"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .ok_or_else(|| ApiError::invalid("Enter a local Ollama port."))?;
            Ok(json!({"models":crate::local_model::models(port).await?}))
        }
        "pap-local-save" => {
            let config: Option<crate::local_model::Model> = if body["remove"] == true {
                None
            } else {
                let model: crate::local_model::Model =
                    serde_json::from_value(body["model"].clone()).map_err(|_| ApiError::invalid("Choose a local model."))?;
                model.verify().await?;
                Some(model)
            };
            engine.pap.configure_model(config)?;
            engine.broadcast_pap_offline_bind();
            engine.emit(json!({"type":"state"}));
            Ok(json!({"ok":true}))
        }
        "pap-local-test" => {
            Ok(json!({"text":engine.pap.ask_model(&text(body,"prompt"),None,crate::engine::Preview::local(engine,body)).await?}))
        }
        "pap-status" => {
            if body.get("refresh").and_then(Value::as_bool) == Some(true) {
                engine.refresh_pap_server_bindings();
            }
            Ok(engine.pap.full_status())
        }
        "pap-config" => {
            if body["enabled"] == false {
                engine.library.remove_access(None)?;
            }
            let out = engine.pap.update_config(
                body.get("enabled").and_then(Value::as_bool),
                body.get("offline_first").and_then(Value::as_bool),
                body.get("require_approval_for_writes").and_then(Value::as_bool),
                opt_text(body, "organization_name"),
            );
            engine.broadcast_pap_offline_bind();
            engine.emit(json!({"type": "state"}));
            Ok(out)
        }
        "pap-agent-shares" => Ok(json!({"policy": "default_deny", "agents": engine.pap.sharing_matrix()})),
        "pap-set-agent-share" => {
            let agent_name = text(body, "agent_name");
            let res = engine.pap.set_agent_share(
                &agent_name,
                body.get("enabled").and_then(Value::as_bool),
                opt_text(body, "access_mode").as_deref(),
                body.get("require_offline_pair").and_then(Value::as_bool),
                body.get("rate_limit_rpm").and_then(Value::as_u64).map(|v| v as u32),
                body.get("redact_pii").and_then(Value::as_bool),
                body.get("custom_boundary").and_then(Value::as_str),
            )?;
            engine.broadcast_pap_offline_bind();
            engine.emit(json!({"type": "state"}));
            Ok(res)
        }
        "pap-kill-switch" => {
            let disabled = engine.pap.kill_switch() + engine.library.remove_access(None)?;
            engine.broadcast_pap_offline_bind();
            engine.emit(json!({"type": "state"}));
            Ok(json!({"disabled_count": disabled}))
        }
        "pap-invite" => {
            if !engine.settings().accepts_incoming() {
                return Err(ApiError::invalid(NEEDS_HOST_ROLE));
            }
            let minutes = body.get("minutes").and_then(Value::as_u64).unwrap_or(10).clamp(1, 7 * 24 * 60);
            let single_use = body.get("single_use").and_then(Value::as_bool).unwrap_or(true);
            let pin = text(body, "pin");
            let agents = body
                .get("allowed_agents")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).map(str::to_string).collect::<Vec<_>>());
            let connect_link = if body.get("embed_connect_ticket").and_then(Value::as_bool) != Some(false) {
                node.wait_online(Duration::from_secs(3)).await;
                // The signed agent invitation already wraps this route in AY/1.
                // Embedding a second URI duplicates the routes and overflows QR.
                // Keep the inner approval at most as long-lived as that URI.
                node.ticket_struct(Some(Duration::from_secs(minutes.min(10) * 60))).ok().and_then(|mut t| {
                    let limit = (autoyou_connect::wire::now_ms() / 1000 + 600) * 1000;
                    t.expires_at_ms = Some(t.expires_at_ms.unwrap_or(limit).min(limit));
                    t.services.clear();
                    t.encode().ok()
                })
            } else {
                None
            };
            engine.pap.create_offline_invite(&engine.my_name(), agents, minutes, single_use, &pin, connect_link)
        }
        "pap-preview-ticket" => engine.pap.preview_offline_ticket(&text(body, "ticket")),
        "pap-redeem-ticket" => engine.pap_redeem_ticket(&text(body, "ticket"), &text(body, "pin"), &credentials(body)).await,
        "pap-set-peer-agents" => {
            let agents = body.get("allowed_agents").and_then(Value::as_array).cloned().unwrap_or_default();
            let agents = agents.iter().filter_map(Value::as_str).map(str::to_string).collect();
            let peer = engine.pap.set_peer_agents(&text(body, "peer_id"), agents)?;
            engine.broadcast_pap_offline_bind();
            engine.emit(json!({"type": "state"}));
            Ok(json!({"peer": peer}))
        }
        "pap-peer-invoke" => {
            engine.invoke_with_preview(&text(body, "peer_id"), &text(body, "agent_name"), &text(body, "prompt"), body).await
        }
        "pap-approvals" => Ok(json!({"approvals": engine.pap.list_approvals()})),
        "pap-decide-approval" => {
            engine
                .pap_decide_approval(&text(body, "approval_id"), &opt_text(body, "decision").unwrap_or_else(|| "declined".into()))
                .await
        }
        "pap-audit-log" => {
            let limit = body.get("limit").and_then(Value::as_u64).unwrap_or(60) as usize;
            Ok(json!({"events": engine.pap.audit_log(limit)}))
        }
        "pap-reapprove-peer" => {
            engine.pap.reapprove(&text(body, "peer_id"))?;
            Ok(json!({}))
        }
        "pap-revoke-peer" => {
            engine.library.remove_access(Some(&text(body, "peer_id")))?;
            let removed = engine.pap.revoke_peer(&text(body, "peer_id"));
            engine.broadcast_pap_offline_bind();
            engine.emit(json!({"type": "state"}));
            Ok(json!({"revoked": removed}))
        }
        _ => {
            tracing::warn!(command, "unknown command");
            Err(ApiError::invalid("This version can't do that. Update AutoYou Connect, then try again."))
        }
    }
}

fn default_downloads_dir() -> Option<PathBuf> {
    if let Some(test_root) = std::env::var_os("AUTOYOU_TEST_ROOT").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(test_root).join("Downloads"));
    }
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"))?;
    Some(PathBuf::from(home).join("Downloads"))
}

fn preview(engine: &Arc<Engine>, link: &str) -> Result<Value, ApiError> {
    let link = link.trim();
    if link.starts_with(autoyou_connect::wire::pap::PAP_TICKET_PREFIX)
        || link.starts_with("ay://a#")
        || link.to_ascii_lowercase().starts_with("autoyou-connect://pap#t=")
        || link.to_ascii_lowercase().starts_with("autoyou://pap#t=")
    {
        return engine.pap.preview_offline_ticket(link);
    }
    if let Some(peer) = inspect_peer_link_input(link) {
        let is_offer = peer.command == PEER_COMMAND_OFFER;
        return Ok(json!({
            "kind": if is_offer { "peer-link-offer" } else { "peer-link-answer" },
            "name": if is_offer { "Peer Link invitation" } else { "Peer Link reply" },
            "command": peer.command,
            "invitation_id": peer.invitation_id,
            "needs_password": is_offer,
            "needs_code": false,
            "apps": [],
            "expired": false,
        }));
    }
    if let Some(srv) = inspect_server_input(link) {
        let name = match srv.url.as_deref().and_then(|u| u.split("://").nth(1)) {
            Some(host_label) => format!("AutoYou server ({host_label})"),
            None => "AutoYou server".into(),
        };
        return Ok(json!({
            "kind": "autoyou-server-sctp",
            "name": name,
            "server_url": srv.url,
            "encrypted": srv.encrypted,
            "needs_password": srv.encrypted || srv.otp.is_none(),
            "needs_code": !srv.encrypted && srv.otp.is_none(),
            "apps": ["web-workspace"],
            "expired": false,
        }));
    }
    if link.starts_with('{') {
        return Ok(
            json!({"kind": "autoyou-server", "name": "AutoYou server", "needs_password": false, "needs_code": false, "apps": []}),
        );
    }
    let ticket = ConnectTicket::decode(link).map_err(|error| match error {
        ProtocolError::Expired => ConnectError::from(error).into(),
        _ => ApiError::invalid(PASTE_AN_INVITE),
    })?;
    let host = ticket
        .endpoint_id()
        .map_err(|_| ApiError::invalid("That doesn't look like an AutoYou link. Copy all of it and try again."))?;
    if host == engine.node.endpoint_id() {
        return Err(ApiError::new("self", "This is your own invite link. Send it to the device you want to connect."));
    }
    let known = engine.node.client().hosts().into_iter().any(|(id, _)| id == host);
    Ok(json!({
        "kind": "connect", "host": host, "short_id": crate::engine::short_id(&host),
        "name": ticket.name, "mode": ticket.security,
        "needs_password": ticket.security.needs_password(), "needs_code": ticket.security.needs_totp(),
        "apps": ticket.services, "pap": ticket.pap, "expires_at_ms": ticket.expires_at_ms,
        "expired": ticket.expired(autoyou_connect::wire::now_ms()), "known": known,
    }))
}
