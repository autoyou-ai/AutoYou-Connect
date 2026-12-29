// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The AutoYou Connect app: one engine and one UI, used by the desktop tray
//! app (Tauri IPC), the `autoyou-connect` CLI and the loopback browser
//! dashboard (which also hosts calls on Linux).

pub mod api;
mod authenticator;
mod call_cache;
mod call_settings;
pub mod dashboard;
pub mod desktop;
pub mod discover;
pub mod engine;
pub mod files;
mod library;
#[cfg(target_os = "linux")]
pub mod linux;
mod local_model;
pub mod pairing_manager;
pub mod pap;
pub mod profile;
pub mod qr;
pub mod server_client;
pub mod settings;

pub use engine::{ApiError, Engine, Platform};
pub use settings::UiSettings;

/// The UI files, also served from disk by the desktop app.
pub mod ui {
    pub const INDEX: &str = include_str!("../ui/index.html");
    pub const CSS: &str = include_str!("../ui/app.css");
    pub const CHAT_JS: &str = include_str!("../ui/chat-rich.js");
    pub const CHAT_CSS: &str = include_str!("../ui/chat-rich.css");
    pub const JS: &str = include_str!("../ui/app.js");
    pub const PERSONAL_JS: &str = include_str!("../ui/personal.js");
    pub const ICONS: &str = include_str!("../ui/icons.svg");
    pub const LOGO: &[u8] = include_bytes!("../ui/logo.png");
    pub const OAUTH_GOOGLE: &str = include_str!("../ui/oauth-google.svg");
    pub const OAUTH_APPLE: &[u8] = include_bytes!("../ui/oauth-apple.png");
    pub const OAUTH_GITHUB: &str = include_str!("../ui/oauth-github.svg");
}

use autoyou_connect::{ConnectNode, IrohConfig, NetworkMode, NodeError, NodeOptions};
use std::path::PathBuf;

/// The computer's name, for a friendly default device name.
pub fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .ok()
        .filter(|name| !name.trim().is_empty())
        .map(|name| {
            let lower = name.to_lowercase();
            let mut chars = lower.chars();
            chars.next().map(|first| first.to_uppercase().collect::<String>() + chars.as_str()).unwrap_or_default()
        })
        .unwrap_or_else(|| "My computer".into())
}

/// Start a node from saved app settings and return it with its engine.
pub async fn start(
    state_dir: Option<PathBuf>,
    network_override: Option<IrohConfig>,
    platform: Platform,
    accept: bool,
) -> Result<std::sync::Arc<Engine>, NodeError> {
    let dir = state_dir.unwrap_or_else(autoyou_connect::auth::store::default_state_dir);
    std::fs::create_dir_all(&dir).map_err(|e| {
        tracing::debug!(error = %e, "data folder not created");
        NodeError::Invalid(format!("Couldn't create the data folder at {}. Check that you can add files there.", dir.display()))
    })?;
    let settings = UiSettings::load(&dir).map_err(|e| NodeError::Invalid(e.into()))?;
    let mut options = NodeOptions::named(&default_device_name());
    options.state_dir = Some(dir.clone());
    options.webrtc.ice_profile = Some(dir.clone());
    options.accept = accept && settings.accepts_incoming();
    options.network = match network_override {
        Some(config) => config,
        None => {
            let mode: NetworkMode = settings.network.parse().map_err(NodeError::Invalid)?;
            IrohConfig { mode, port: settings.port, advertise: Vec::new() }
        }
    };
    let loopback_only = matches!(options.network.mode, NetworkMode::Loopback);
    if loopback_only {
        options.webrtc = autoyou_connect_webrtc::WebRtcConfig::loopback();
    }
    let node = ConnectNode::start(options).await?;
    let engine = Engine::new_with_network(node, dir, settings, platform, loopback_only);
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    profile::listen(&engine).await?;
    engine.start();
    Ok(engine)
}
