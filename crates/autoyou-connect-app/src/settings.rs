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
    pub fn load(dir: &Path) -> Self {
        let mut loaded: Self =
            std::fs::read(dir.join("ui.json")).ok().and_then(|bytes| serde_json::from_slice(&bytes).ok()).unwrap_or_default();
        if let Some(normalized) = normalize_role(&loaded.role) {
            loaded.role = normalized.into();
        } else {
            loaded.role = default_role();
        }
        loaded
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
