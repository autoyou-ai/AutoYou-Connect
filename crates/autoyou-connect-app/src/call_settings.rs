// SPDX-License-Identifier: Apache-2.0

//! Keep imported passwords in the profile. They never belong in public offers or ui.json.
use crate::{ApiError, Engine};
use autoyou_connect_webrtc::ice::{self, IceServerSpec};
use serde_json::{Value, json};
use std::path::PathBuf;

const BAD_FORMAT: &str = "Use a server list or an iceServers object. Each relay needs a username and credential. Check the addresses and the 16 KB limit.";
const SAVE_ERROR: &str = "Could not update this profile's private call settings.";

fn path(engine: &Engine) -> PathBuf {
    engine.state_dir.join("call-servers.json")
}

pub(super) fn managed() -> bool {
    std::env::var_os("AUTOYOU_CONNECT_ICE_SERVERS_FILE").is_some()
}

pub(super) fn imported(engine: &Engine) -> bool {
    !matches!(path(engine).symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

fn summary(servers: &[IceServerSpec]) -> Value {
    let mut discovery = 0;
    let mut relay = 0;
    let mut udp = false;
    for address in servers.iter().flat_map(|server| &server.urls) {
        if let Some(url) = ice::parse_ice_url(address) {
            if url.is_turn {
                relay += 1;
                udp |= url.udp && address.starts_with("turn:") && !url.host.contains(':');
            } else {
                discovery += 1;
            }
        }
    }
    json!({"discovery":discovery,"relay":relay,"udp":udp})
}

pub(super) fn configure(engine: &Engine, body: &Value) -> Result<Value, ApiError> {
    if managed() {
        return Err(ApiError::invalid("Call settings are managed on this computer."));
    }
    let file = path(engine);
    if let Some(root) = std::env::var_os("AUTOYOU_TEST_ROOT") {
        let base = std::fs::canonicalize(root).map_err(|_| ApiError::invalid(SAVE_ERROR))?;
        if !engine.state_dir.canonicalize().is_ok_and(|p| p.starts_with(base)) {
            return Err(ApiError::invalid(SAVE_ERROR));
        }
    }
    let action = body["action"].as_str().unwrap_or_default();
    match action {
        "status" => {
            return Ok(ice::for_profile(Some(&engine.state_dir))
                .map_err(ApiError::invalid)?
                .as_deref()
                .map(summary)
                .unwrap_or(Value::Null));
        }
        "clear" => {
            if let Err(e) = std::fs::remove_file(&file)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                return Err(ApiError::invalid(SAVE_ERROR));
            }
            return Ok(json!({}));
        }
        "preview" | "save" => (),
        _ => return Err(ApiError::invalid("Choose how to update call settings.")),
    }
    let input = body["json"].as_str().ok_or_else(|| ApiError::invalid(BAD_FORMAT))?;
    let servers = ice::decode_servers(input.as_bytes()).map_err(|_| ApiError::invalid(BAD_FORMAT))?;
    if servers.is_empty() {
        return Err(ApiError::invalid("Choose at least one server. To stop using the list, choose Remove."));
    }
    if action == "save" {
        let data = zeroize::Zeroizing::new(serde_json::to_vec(&servers).map_err(|_| ApiError::invalid(BAD_FORMAT))?);
        autoyou_connect::auth::store::write_atomic(&file, &data).map_err(|_| ApiError::invalid(SAVE_ERROR))?;
    }
    Ok(summary(&servers))
}
