// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! App preferences kept next to the connection state (`ui.json`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

fn anywhere() -> String {
    "public".into()
}

fn default_role() -> String {
    "both".into()
}

pub fn normalize_role(role: &str) -> Option<&'static str> {
    match role.trim().to_ascii_lowercase().as_str() {
        "both" | "dual" | "all" => Some("both"),
        "host" | "server" => Some("host"),
        "client" | "peer" | "join" => Some("client"),
        _ => None,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UiSettings {
    /// The first-run setup has been completed.
    #[serde(default)]
    pub onboarded: bool,
    /// Operating role: `both` (host + client), `host` (server only), or `client` (client only).
    #[serde(default = "default_role")]
    pub role: String,
    /// `public` (anywhere, the default), `direct` (this network only), or
    /// relay URL(s).
    #[serde(default = "anywhere")]
    pub network: String,
    #[serde(default)]
    pub port: u16,
    /// Optional `stun:`/`turn:` servers for calls across networks.
    #[serde(default)]
    pub ice_servers: Vec<String>,
    /// Hosts the user disconnected from on purpose: not reconnected.
    #[serde(default)]
    pub paused_hosts: BTreeSet<String>,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            onboarded: false,
            role: default_role(),
            network: anywhere(),
            port: 0,
            ice_servers: Vec::new(),
            paused_hosts: BTreeSet::new(),
        }
    }
}

impl UiSettings {
    pub fn load(dir: &Path) -> Result<Self, &'static str> {
        // Only a genuinely new profile should receive the first-run network and role.
        let mut loaded: Self = match std::fs::read(dir.join("ui.json")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err("Cannot read the saved connection settings. Check your file permissions."),
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|_| "Cannot read the saved connection settings. Restore ui.json.")?
            }
        };
        loaded.role = normalize_role(&loaded.role).ok_or("Check the saved device role in ui.json.")?.into();
        check_ice_urls(&loaded.ice_servers)?;
        Ok(loaded)
    }

    pub fn save(&self, dir: &Path) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        autoyou_connect::auth::store::write_atomic(&dir.join("ui.json"), &bytes).map_err(|e| e.to_string())
    }

    pub fn accepts_incoming(&self) -> bool {
        self.role != "client"
    }

    pub fn joins_outgoing(&self) -> bool {
        self.role != "host"
    }

    pub fn network_label(&self) -> &'static str {
        match self.network.as_str() {
            "public" => "anywhere",
            "direct" => "local",
            "quic" => "noq-quic",
            "loopback" => "this-computer",
            _ => "relay",
        }
    }
}

pub(crate) fn check_ice_urls(urls: &[String]) -> Result<(), &'static str> {
    if urls.len() > 8
        || urls.iter().any(|url| {
            url.len() > 512
                || !["stun:", "turn:", "turns:"].iter().any(|s| url.starts_with(s))
                || autoyou_connect_webrtc::ice::parse_ice_url(url).is_none()
        })
    {
        return Err("Enter up to eight call helper addresses without passwords.");
    }
    Ok(())
}
