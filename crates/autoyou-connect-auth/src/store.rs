// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Persisted Connect state: the endpoint identity, the host policy and peer
//! grants, and the hosts a client has paired with.
//!
//! Directory resolution, first match wins:
//! 1. an explicit path from the embedding app (Android/iOS must pass one);
//! 2. `$AUTOYOU_TEST_ROOT/me.autoyou.connect` (tests never touch live state);
//! 3. `AUTOYOU_CONNECT_HOME`;
//! 4. the platform data directory under `me.autoyou.connect`, separate from
//!    the retired Python client's preferences and encrypted history.
//!
//! Files are written atomically (temp + rename) and created owner-only on
//! Unix. OS keystore sealing of `identity.key` is a platform adapter concern.

use crate::{AuthError, SecurityMode, password::PasswordVerifier, random_bytes};
use autoyou_connect_wire::{
    auth::{b64, unb64_32},
    grant::ClientGrant,
    scope,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const HOME_ENV: &str = "AUTOYOU_CONNECT_HOME";
pub const TEST_ROOT_ENV: &str = "AUTOYOU_TEST_ROOT";
const STATE_DIRECTORY: &str = "me.autoyou.connect";

pub fn default_state_dir() -> PathBuf {
    if let Some(root) = std::env::var_os(TEST_ROOT_ENV).filter(|v| !v.is_empty()) {
        return PathBuf::from(root).join(STATE_DIRECTORY);
    }
    if let Some(home) = std::env::var_os(HOME_ENV).filter(|v| !v.is_empty()) {
        return PathBuf::from(home);
    }
    platform_dir()
}

fn platform_dir() -> PathBuf {
    let env = |key: &str| std::env::var_os(key).filter(|v| !v.is_empty()).map(PathBuf::from);
    if cfg!(windows) {
        if let Some(local) = env("LOCALAPPDATA") {
            return local.join(STATE_DIRECTORY);
        }
    } else if cfg!(target_os = "macos") {
        if let Some(home) = env("HOME") {
            return home.join("Library").join("Application Support").join(STATE_DIRECTORY);
        }
    } else if let Some(data) = env("XDG_DATA_HOME") {
        return data.join(STATE_DIRECTORY);
    } else if let Some(home) = env("HOME") {
        return home.join(".local").join("share").join(STATE_DIRECTORY);
    }
    PathBuf::from(".me.autoyou.connect")
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkSecret {
    pub secret: String,
    #[serde(default)]
    pub expires_at_ms: Option<u64>,
    pub created_at_ms: u64,
}

impl std::fmt::Debug for LinkSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinkSecret")
            .field("secret", &"<redacted>")
            .field("expires_at_ms", &self.expires_at_ms)
            .field("created_at_ms", &self.created_at_ms)
            .finish()
    }
}

impl LinkSecret {
    pub fn generate(expires_at_ms: Option<u64>) -> Result<Self, AuthError> {
        Ok(Self { secret: b64(&random_bytes::<32>()?), expires_at_ms, created_at_ms: autoyou_connect_wire::now_ms() })
    }
    pub fn bytes(&self) -> Result<[u8; 32], AuthError> {
        unb64_32(&self.secret).map_err(|_| AuthError::Invalid)
    }
    pub fn active(&self, now_ms: u64) -> bool {
        self.expires_at_ms.is_none_or(|at| at > now_ms)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpRecord {
    pub secret_base32: String,
    #[serde(default)]
    pub last_step: Option<u64>,
}

impl std::fmt::Debug for TotpRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpRecord").field("secret_base32", &"<redacted>").field("last_step", &self.last_step).finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerRecord {
    pub grant: ClientGrant,
    pub generation_floor: u64,
    #[serde(default)]
    pub name: Option<String>,
    pub paired_at_ms: u64,
    #[serde(default)]
    pub last_seen_ms: u64,
}

fn default_scopes() -> Vec<String> {
    vec![
        scope::CHAT.into(),
        scope::BROWSER.into(),
        scope::FILES.into(),
        scope::MEDIA.into(),
        scope::PEER.into(),
        scope::PAP.into(),
    ]
}

fn default_grant_days() -> u32 {
    365
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostState {
    pub version: u8,
    pub name: String,
    pub owner_key: String,
    #[serde(default)]
    pub security: SecurityMode,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    #[serde(default = "default_grant_days")]
    pub grant_days: u32,
    /// Reusable ticket secret for `Link`, `Password` and `PasswordTotp`.
    #[serde(default)]
    pub link: Option<LinkSecret>,
    #[serde(default)]
    pub password: Option<PasswordVerifier>,
    #[serde(default)]
    pub totp: Option<TotpRecord>,
    /// Ask for the password (and code) on every session, not only pairing.
    #[serde(default)]
    pub password_every_session: bool,
    /// A space: everyone connected to this host sees who is online and
    /// shares one group conversation (relayed by the host).
    #[serde(default)]
    pub space: bool,
    #[serde(default)]
    pub peers: BTreeMap<String, PeerRecord>,
    /// Shared applications, interpreted by `autoyou-connect-http`.
    #[serde(default)]
    pub services: BTreeMap<String, Value>,
}

impl HostState {
    pub fn new(name: &str) -> Result<Self, AuthError> {
        Ok(Self {
            version: 1,
            name: name.to_string(),
            owner_key: format!("connect-host-{}", b64(&random_bytes::<12>()?)),
            security: SecurityMode::Invite,
            scopes: default_scopes(),
            grant_days: default_grant_days(),
            link: None,
            password: None,
            totp: None,
            password_every_session: false,
            space: false,
            peers: BTreeMap::new(),
            services: BTreeMap::new(),
        })
    }

    /// Make the stored policy consistent with `security`, creating the
    /// reusable link secret when the mode needs one.
    pub fn ensure_consistent(&mut self) -> Result<(), AuthError> {
        if self.security.needs_password() && self.password.is_none() {
            return Err(AuthError::Invalid);
        }
        if self.security.needs_totp() && self.totp.is_none() {
            return Err(AuthError::Invalid);
        }
        if self.security != SecurityMode::Invite && self.link.is_none() {
            self.link = Some(LinkSecret::generate(None)?);
        }
        Ok(())
    }

    pub fn grant_lifetime_ms(&self) -> u64 {
        u64::from(self.grant_days.clamp(1, 3650)) * 24 * 3600 * 1000
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostProtocol {
    #[default]
    Connect,
    AutoYouServer,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownHost {
    #[serde(default)]
    pub name: Option<String>,
    /// Iroh `EndpointTicket` text used to dial the host again.
    pub endpoint_ticket: String,
    pub grant: ClientGrant,
    #[serde(default)]
    pub protocol: HostProtocol,
    pub generation_floor: u64,
    #[serde(default)]
    pub services: Vec<String>,
    pub paired_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClientState {
    #[serde(default)]
    pub version: u8,
    #[serde(default)]
    pub hosts: BTreeMap<String, KnownHost>,
}

/// One state directory: `identity.key`, `host.json`, `client.json`.
#[derive(Debug, Clone)]
pub struct StateDir {
    root: PathBuf,
}

impl StateDir {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, AuthError> {
        let root = root.into();
        std::fs::create_dir_all(&root).map_err(storage)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700));
        }
        Ok(Self { root })
    }

    pub fn open_default() -> Result<Self, AuthError> {
        Self::open(default_state_dir())
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The 32-byte Ed25519 seed of this device's endpoint key.
    pub fn identity(&self) -> Result<Zeroizing<[u8; 32]>, AuthError> {
        let path = self.root.join("identity.key");
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(Zeroizing::new(unb64_32(text.trim()).map_err(|_| AuthError::Invalid)?)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let seed = Zeroizing::new(random_bytes::<32>()?);
                write_atomic(&path, b64(seed.as_ref()).as_bytes())?;
                Ok(seed)
            }
            Err(error) => Err(storage(error)),
        }
    }

    pub fn load_host(&self, default_name: &str) -> Result<HostState, AuthError> {
        match self.load::<HostState>("host.json")? {
            Some(state) => Ok(state),
            None => HostState::new(default_name),
        }
    }

    pub fn save_host(&self, state: &HostState) -> Result<(), AuthError> {
        self.save("host.json", state)
    }

    pub fn load_client(&self) -> Result<ClientState, AuthError> {
        Ok(self.load::<ClientState>("client.json")?.unwrap_or_default())
    }

    pub fn save_client(&self, state: &ClientState) -> Result<(), AuthError> {
        self.save("client.json", state)
    }

    fn load<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, AuthError> {
        match std::fs::read(self.root.join(name)) {
            Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|e| AuthError::Storage(format!("{name}: {e}"))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(storage(error)),
        }
    }

    fn save<T: Serialize>(&self, name: &str, value: &T) -> Result<(), AuthError> {
        let bytes = serde_json::to_vec_pretty(value).map_err(|e| AuthError::Storage(e.to_string()))?;
        write_atomic(&self.root.join(name), &bytes)
    }
}

fn storage(error: std::io::Error) -> AuthError {
    AuthError::Storage(error.to_string())
}

/// Write `bytes` to `path` via a sibling temp file and an atomic rename.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), AuthError> {
    use std::io::Write;
    let parent = path.parent().ok_or_else(|| AuthError::Storage("no parent directory".into()))?;
    std::fs::create_dir_all(parent).map_err(storage)?;
    let suffix = b64(&random_bytes::<6>()?);
    let temp = parent.join(format!(".{}.{suffix}.tmp", path.file_name().and_then(|n| n.to_str()).unwrap_or("state")));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result.map_err(storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let base = std::env::var_os(TEST_ROOT_ENV).map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        base.join(format!("ayc-store-{name}-{}", b64(&random_bytes::<6>().unwrap())))
    }

    #[test]
    fn identity_is_stable_and_states_round_trip() {
        let root = temp_root("roundtrip");
        let dir = StateDir::open(&root).unwrap();
        let first = dir.identity().unwrap();
        assert_eq!(*first, *dir.identity().unwrap());
        let mut host = dir.load_host("Synthetic Host").unwrap();
        host.security = SecurityMode::Link;
        host.ensure_consistent().unwrap();
        assert!(host.link.is_some());
        dir.save_host(&host).unwrap();
        let loaded = dir.load_host("ignored").unwrap();
        assert_eq!(loaded.name, "Synthetic Host");
        assert_eq!(loaded.link, host.link);
        assert!(dir.load_client().unwrap().hosts.is_empty());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn password_modes_require_their_secrets() {
        let mut host = HostState::new("Synthetic").unwrap();
        host.security = SecurityMode::PasswordTotp;
        assert!(host.ensure_consistent().is_err());
    }

    #[test]
    fn default_dir_honours_test_root() {
        // The root conftest sets AUTOYOU_TEST_ROOT for pytest; cargo test may
        // not. Either way the resolved path must not be the platform default
        // when the variable is present.
        if let Some(root) = std::env::var_os(TEST_ROOT_ENV).filter(|v| !v.is_empty()) {
            assert_eq!(default_state_dir(), PathBuf::from(root).join(STATE_DIRECTORY));
        }
    }

    #[test]
    fn test_root_overrides_an_exported_live_home() {
        // A child process avoids mutating environment variables in parallel tests.
        let root = std::env::temp_dir().join("synthetic-connect-state-check");
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "store::tests::default_dir_honours_test_root"])
            .env(TEST_ROOT_ENV, &root)
            .env(HOME_ENV, root.join("synthetic-live-home"))
            .status()
            .unwrap();
        assert!(status.success());
    }
}
