// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Personal Agent Protocol (Poppy v1.0) offline pairing & safe `autoyou_agents`
//! sharing manager for AutoYou Connect (`autoyou-connect-app`).
//!
//! Persists all state atomically inside `state_dir/pap.json` (honoring
//! `AUTOYOU_TEST_ROOT`), enforces strict default-deny + four-tier safety rules
//! identical to `AutoYou-Server/shared/pap/agent_sharing.py`, mints & verifies
//! signed single-use offline pairing tickets (`aypap1.` + `ConnectTicket.pap`),
//! tracks connected PAP peers and pending Operations v3 approvals, enforces
//! per-peer sliding-window rate limits, applies Spec §10.2 DLP redaction, and
//! maintains a bounded sanitized audit trail.
//!
//! Connect has no agents of its own. This module decides whether a paired
//! device may use one; the engine then runs it on a connected AutoYou server.

use crate::engine::ApiError;
use autoyou_connect::wire::{
    now_ms,
    pap::{
        BUILTIN_AGENT_CATALOG, MAX_SHARED_PROMPT_CHARS, PAP_OFFLINE_PROTOCOL, PAP_PROTOCOL_VERSION, PapAccessMode,
        PapOfflineTicket, PapSafetyTier, PapTicketMetadata, classify_agent_tier, clean_request_text, detect_mutating_intent,
        ed25519_jwk, fingerprint_endpoint, fingerprint_public_key, is_valid_agent_name, never_shareable_reason,
        sanitize_pap_value, scrub_pap_text,
    },
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;
use subtle::ConstantTimeEq;

const NEVER_SHARED: &str = "This agent can't be shared.";
const INVITE_EXPIRED: &str = "This agent invite has expired. Ask for a new one.";
const INVITE_NOT_MADE: &str =
    "Couldn't make the invite. Use a shorter name for this device, or put fewer agents in it, then try again.";
const MAX_AUDIT_ENTRIES: usize = 500;
const MAX_PENDING_APPROVALS: usize = 128;
/// Requests one device may have waiting for the owner at once.
const MAX_WAITING_PER_PEER: usize = 5;
/// Wrong PINs one ticket accepts before it stops working.
const MAX_PIN_ATTEMPTS: u32 = 5;
const APPROVAL_TTL_MS: u64 = 900_000;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|p| p.into_inner())
}

fn random_hex(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    let rng = SystemRandom::new();
    let _ = rng.fill(&mut buf);
    let mut out = String::with_capacity(nbytes * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn hash_pin(pin: &str, salt: &str) -> String {
    sha256_hex(&format!("{salt}:{}", pin.trim()))
}

fn hash_request(agent_name: &str, prompt: &str, action: &str) -> String {
    sha256_hex(&json!([agent_name, prompt, action]).to_string())
}

fn approval_challenge(approval: &PendingPapApproval) -> Value {
    json!({
        "error": "approval_required",
        "operation": {
            "operation_id": approval.operation_id,
            "revision": approval.revision,
            "summary": approval.summary,
            "terms": approval.terms,
        }
    })
}

fn verify_pin(pin: &str, salt: &str, expected_hex: &str) -> bool {
    if expected_hex.is_empty() {
        return true;
    }
    let actual = hash_pin(pin, salt);
    actual.as_bytes().ct_eq(expected_hex.as_bytes()).into()
}

/// The key that signs this device's tickets, made on first use.
fn load_signing_key(state_dir: &Path) -> Result<Ed25519KeyPair, String> {
    let path = state_dir.join("pap-signing.key");
    let seed = match std::fs::read_to_string(&path) {
        Ok(text) => URL_SAFE_NO_PAD.decode(text.trim()).map_err(|e| e.to_string())?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut seed = vec![0u8; 32];
            SystemRandom::new().fill(&mut seed).map_err(|_| "no secure random numbers".to_string())?;
            autoyou_connect::auth::store::write_atomic(&path, URL_SAFE_NO_PAD.encode(&seed).as_bytes())
                .map_err(|e| e.to_string())?;
            seed
        }
        Err(error) => return Err(error.to_string()),
    };
    Ed25519KeyPair::from_seed_unchecked(&seed).map_err(|e| e.to_string())
}

fn read_ticket(raw: &str) -> Result<PapOfflineTicket, ApiError> {
    PapOfflineTicket::decode(raw, |key, message, signature| {
        UnparsedPublicKey::new(&ED25519, key).verify(message, signature).is_ok()
    })
    .map_err(|_| {
        ApiError::invalid("That isn't a complete agent invite, or it was changed. Copy all of it again, or ask for a new one.")
    })
}

/// The everyday name of an agent, as the app shows it: `Notes` for `notes_agent`, `My helper` for `my_helper`.
pub fn agent_label(agent_name: &str) -> String {
    if let Some((_, label, _)) = BUILTIN_AGENT_CATALOG.iter().find(|(name, _, _)| *name == agent_name) {
        return label.strip_suffix(" Agent").unwrap_or(label).to_string();
    }
    let words = agent_name.strip_suffix("_agent").unwrap_or(agent_name).replace('_', " ");
    let mut letters = words.chars();
    letters.next().map(|first| first.to_uppercase().chain(letters).collect::<String>()).unwrap_or_default()
}

/// The agents from a list that may be granted to a paired device at all.
fn clean_agent_grants(agents: Vec<String>) -> Vec<String> {
    let mut clean: Vec<String> = agents
        .into_iter()
        .map(|a| a.trim().to_ascii_lowercase())
        .filter(|a| is_valid_agent_name(a) && classify_agent_tier(a) != PapSafetyTier::NeverShareable)
        .collect();
    clean.sort();
    clean.dedup();
    clean.truncate(24);
    clean
}

fn scopes_for_agents(agents: &[String]) -> Vec<String> {
    let mut scopes = vec!["autoyou:read".to_string(), "autoyou:chat".to_string()];
    scopes.extend(agents.iter().map(|a| format!("agent:{a}:read")));
    scopes
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSharePolicy {
    pub agent_name: String,
    pub enabled: bool,
    pub access_mode: PapAccessMode,
    #[serde(default = "default_true")]
    pub require_signed_in: bool,
    #[serde(default)]
    pub require_offline_pair: bool,
    #[serde(default)]
    pub allowed_peers: Vec<String>,
    #[serde(default = "default_rpm")]
    pub rate_limit_rpm: u32,
    #[serde(default = "default_max_bytes")]
    pub max_response_bytes: usize,
    #[serde(default = "default_true")]
    pub redact_pii: bool,
    #[serde(default)]
    pub custom_boundary: String,
    #[serde(default)]
    pub updated_at_ms: u64,
}

fn default_true() -> bool {
    true
}
fn default_rpm() -> u32 {
    20
}
fn default_max_bytes() -> usize {
    16 * 1024
}

impl AgentSharePolicy {
    pub fn default_for(agent_name: &str) -> Self {
        let norm = agent_name.trim().to_ascii_lowercase();
        let tier = classify_agent_tier(&norm);
        let access_mode = match tier {
            PapSafetyTier::PublicSafe => PapAccessMode::ReadOnly,
            PapSafetyTier::PersonalScoped => PapAccessMode::AskBeforeWrite,
            PapSafetyTier::HighRiskGated => PapAccessMode::AskEveryCall,
            PapSafetyTier::NeverShareable => PapAccessMode::Disabled,
        };
        Self {
            agent_name: norm,
            enabled: false,
            access_mode,
            require_signed_in: tier != PapSafetyTier::PublicSafe,
            require_offline_pair: true,
            allowed_peers: Vec::new(),
            rate_limit_rpm: if tier == PapSafetyTier::HighRiskGated { 10 } else { 20 },
            max_response_bytes: if tier == PapSafetyTier::HighRiskGated { 8192 } else { 16384 },
            redact_pii: true,
            custom_boundary: String::new(),
            updated_at_ms: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflineIssuedTicket {
    pub ticket_id: String,
    pub nonce: String,
    pub allowed_agents: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub require_pin: bool,
    #[serde(default)]
    pub pin_hash: String,
    pub single_use: bool,
    pub used: bool,
    #[serde(default)]
    pub failed_pin_attempts: u32,
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfflinePapPeer {
    pub peer_id: String,
    pub peer_fingerprint: String,
    pub peer_name: String,
    pub transport_mode: String,
    /// The agents this device may use here. Empty means none.
    #[serde(default)]
    pub allowed_agents: Vec<String>,
    /// The agents this device says it shares with us.
    #[serde(default)]
    pub advertised_agents: Vec<Value>,
    #[serde(default)]
    pub granted_scopes: Vec<String>,
    pub paired_at_ms: u64,
    pub last_seen_ms: u64,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingPapApproval {
    pub approval_id: String,
    pub source: String, // "peer" | "server"
    pub source_id: String,
    pub company_name: String,
    pub domain: String,
    pub agent_name: String,
    pub safety_tier: String,
    pub interface: String,
    pub operation_id: String,
    pub revision: String,
    pub summary: String,
    pub terms: Value,
    /// "pending", "approved", "declined", "expired" or "used" for a peer; a server may report others.
    pub status: String,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    /// Identifies the exact request, so an approval cannot be spent on another one.
    #[serde(skip)]
    pub request_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PapAuditEntry {
    pub id: u64,
    pub at_ms: u64,
    pub peer_id: String,
    pub agent_name: String,
    pub interface: String,
    pub intent: String,
    pub decision: String,
    pub reason: String,
    pub prompt_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PapSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub offline_first: bool,
    #[serde(default = "default_true")]
    pub require_approval_for_writes: bool,
    #[serde(default)]
    pub organization_name: String,
}

impl Default for PapSettings {
    fn default() -> Self {
        Self { enabled: true, offline_first: true, require_approval_for_writes: true, organization_name: String::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PapPersistedState {
    #[serde(default)]
    settings: PapSettings,
    #[serde(default)]
    agent_shares: BTreeMap<String, AgentSharePolicy>,
    #[serde(default)]
    issued_tickets: BTreeMap<String, OfflineIssuedTicket>,
    #[serde(default)]
    peers: BTreeMap<String, OfflinePapPeer>,
    #[serde(default)]
    audit_seq: u64,
    #[serde(default)]
    audit_log: VecDeque<PapAuditEntry>,
}

/// Outcome of evaluating an inbound offline PAP shared-agent invocation.
#[derive(Debug, Clone)]
pub enum InvokeEvalOutcome {
    /// The device may use the agent for this one request.
    Allowed(Box<PermittedRun>),
    ApprovalRequired {
        /// Set when the owner has not been shown this request yet.
        approval: Option<Box<PendingPapApproval>>,
        challenge: Value,
    },
    Denied {
        status_code: u16,
        error: &'static str,
        message: String,
    },
}

/// A request that passed every check and has to be run now.
#[derive(Debug, Clone)]
pub struct PermittedRun {
    pub peer_id: String,
    pub agent_name: String,
    pub prompt: String,
    pub action: String,
    pub intent: &'static str,
    tier: PapSafetyTier,
    access_mode: PapAccessMode,
    max_response_bytes: usize,
}

pub struct PapManager {
    state_dir: PathBuf,
    endpoint_id: String,
    signing_key: Result<Ed25519KeyPair, String>,
    host_fingerprint: String,
    state: Mutex<PapPersistedState>,
    approvals: Mutex<BTreeMap<String, PendingPapApproval>>,
    rate_buckets: Mutex<HashMap<(String, String), VecDeque<Instant>>>,
}

impl PapManager {
    pub fn open(state_dir: PathBuf, endpoint_id: String, _default_org: String) -> Self {
        let signing_key = load_signing_key(&state_dir);
        let host_fingerprint =
            signing_key.as_ref().map(|key| fingerprint_public_key(key.public_key().as_ref())).unwrap_or_default();
        let persisted: PapPersistedState =
            std::fs::read(state_dir.join("pap.json")).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
        Self {
            state_dir,
            endpoint_id,
            signing_key,
            host_fingerprint,
            state: Mutex::new(persisted),
            approvals: Mutex::new(BTreeMap::new()),
            rate_buckets: Mutex::new(HashMap::new()),
        }
    }

    fn save(&self, state: &PapPersistedState) {
        if let Ok(bytes) = serde_json::to_vec_pretty(state) {
            let _ = autoyou_connect::auth::store::write_atomic(&self.state_dir.join("pap.json"), &bytes);
        }
    }

    pub fn host_fingerprint(&self) -> &str {
        &self.host_fingerprint
    }

    /// The public key this device is known by when it pairs with an AutoYou server.
    pub fn public_jwk(&self) -> Option<Value> {
        self.signing_key.as_ref().ok().map(|key| ed25519_jwk(key.public_key().as_ref()))
    }

    pub fn is_enabled(&self) -> bool {
        lock(&self.state).settings.enabled
    }

    pub fn organization_name(&self, fallback: &str) -> String {
        let name = lock(&self.state).settings.organization_name.trim().to_string();
        if name.is_empty() { fallback.to_string() } else { name }
    }

    pub fn update_config(
        &self,
        enabled: Option<bool>,
        offline_first: Option<bool>,
        require_approval_for_writes: Option<bool>,
        organization_name: Option<String>,
    ) -> Value {
        let mut st = lock(&self.state);
        if let Some(v) = enabled {
            st.settings.enabled = v;
        }
        if let Some(v) = offline_first {
            st.settings.offline_first = v;
        }
        if let Some(v) = require_approval_for_writes {
            st.settings.require_approval_for_writes = v;
        }
        if let Some(org) = organization_name {
            let trimmed: String = org.trim().chars().take(96).collect();
            if !trimmed.is_empty() {
                st.settings.organization_name = trimmed;
            }
        }
        self.save(&st);
        let snap = st.settings.clone();
        drop(st);
        json!(snap)
    }

    /// Build the full 49-agent sharing matrix (default-deny).
    pub fn sharing_matrix(&self) -> Vec<Value> {
        let st = lock(&self.state);
        let mut out = Vec::with_capacity(BUILTIN_AGENT_CATALOG.len());
        for (name, label, tier) in BUILTIN_AGENT_CATALOG {
            let saved = st.agent_shares.get(*name);
            let pol = saved.cloned().unwrap_or_else(|| AgentSharePolicy::default_for(name));
            let shareable = *tier != PapSafetyTier::NeverShareable;
            let enabled = shareable && pol.enabled;
            out.push(json!({
                "agent_name": name,
                "display_name": label,
                "tier": tier.as_str(),
                "shareable": shareable,
                "blocked_reason": never_shareable_reason(name).unwrap_or_default(),
                "enabled": enabled,
                "effectively_shared": enabled,
                "access_mode": if !shareable { "disabled" } else { pol.access_mode.as_str() },
                "require_signed_in": pol.require_signed_in,
                "require_offline_pair": pol.require_offline_pair,
                "allowed_peers": pol.allowed_peers,
                "rate_limit_rpm": if !shareable { 0 } else { pol.rate_limit_rpm },
                "max_response_bytes": if !shareable { 0 } else { pol.max_response_bytes },
                "redact_pii": pol.redact_pii,
                "custom_boundary": pol.custom_boundary,
                "require_user_approver": *tier == PapSafetyTier::HighRiskGated,
            }));
        }
        out
    }

    pub fn shared_agent_summaries(&self) -> Vec<Value> {
        self.sharing_matrix().into_iter().filter(|row| row["effectively_shared"].as_bool() == Some(true)).collect()
    }

    pub fn shared_agent_names(&self) -> Vec<String> {
        self.shared_agent_summaries().into_iter().filter_map(|r| r["agent_name"].as_str().map(str::to_string)).collect()
    }

    pub fn ticket_metadata(&self) -> Option<PapTicketMetadata> {
        let st = lock(&self.state);
        if !st.settings.enabled {
            return None;
        }
        let offline_only = st.settings.offline_first;
        let require_approval = st.settings.require_approval_for_writes;
        drop(st);
        let shared = self.shared_agent_names();
        Some(PapTicketMetadata {
            version: PAP_PROTOCOL_VERSION.into(),
            protocol: PAP_OFFLINE_PROTOCOL.into(),
            shared_agents: shared,
            offline_only,
            require_approval,
        })
    }

    /// Update per-agent sharing policy, strictly enforcing immutable tier safety floors.
    #[allow(clippy::too_many_arguments)]
    pub fn set_agent_share(
        &self,
        agent_name: &str,
        enabled: Option<bool>,
        access_mode: Option<&str>,
        require_offline_pair: Option<bool>,
        rate_limit_rpm: Option<u32>,
        redact_pii: Option<bool>,
        custom_boundary: Option<&str>,
    ) -> Result<Value, ApiError> {
        let norm = agent_name.trim().to_ascii_lowercase();
        if !is_valid_agent_name(&norm) {
            return Err(ApiError::invalid("That isn't an agent's name. Choose an agent from the list."));
        }
        let tier = classify_agent_tier(&norm);
        if tier == PapSafetyTier::NeverShareable {
            if enabled == Some(true) {
                return Err(ApiError::new("blocked", never_shareable_reason(&norm).unwrap_or(NEVER_SHARED)));
            }
            return Ok(json!({
                "agent_name": norm,
                "tier": tier.as_str(),
                "shareable": false,
                "enabled": false,
                "access_mode": "disabled",
            }));
        }

        let mut st = lock(&self.state);
        let mut pol = st.agent_shares.get(&norm).cloned().unwrap_or_else(|| AgentSharePolicy::default_for(&norm));
        if let Some(en) = enabled {
            pol.enabled = en;
        }
        if let Some(raw_mode) = access_mode {
            let parsed = PapAccessMode::parse(raw_mode).ok_or_else(|| {
                ApiError::invalid("Choose what other devices can do: only read, ask you before changes, or ask you every time.")
            })?;
            pol.access_mode = parsed;
        }
        if let Some(off) = require_offline_pair {
            pol.require_offline_pair = off;
        }
        if let Some(rpm) = rate_limit_rpm {
            let cap = if tier == PapSafetyTier::HighRiskGated { 30 } else { 120 };
            pol.rate_limit_rpm = rpm.clamp(1, cap);
        }
        if let Some(pii) = redact_pii {
            pol.redact_pii = pii;
        }
        if let Some(boundary) = custom_boundary {
            pol.custom_boundary = boundary.trim().chars().take(600).collect();
        }

        // Enforce immutable tier safety floors!
        match tier {
            PapSafetyTier::HighRiskGated => {
                pol.access_mode = if pol.enabled { PapAccessMode::AskEveryCall } else { PapAccessMode::Disabled };
                pol.require_signed_in = true;
            }
            PapSafetyTier::PersonalScoped => {
                if pol.enabled && pol.access_mode == PapAccessMode::Disabled {
                    pol.access_mode = PapAccessMode::AskBeforeWrite;
                }
                pol.require_signed_in = true;
            }
            PapSafetyTier::PublicSafe => {
                if pol.enabled && pol.access_mode == PapAccessMode::Disabled {
                    pol.access_mode = PapAccessMode::ReadOnly;
                }
            }
            PapSafetyTier::NeverShareable => unreachable!(),
        }
        pol.updated_at_ms = now_ms();
        let saved_copy = pol.clone();
        st.agent_shares.insert(norm.clone(), pol);
        Self::push_audit_locked(
            &mut st,
            "owner",
            &norm,
            "ui",
            "policy_update",
            "allowed",
            &format!("enabled={} mode={} tier={}", saved_copy.enabled, saved_copy.access_mode.as_str(), tier.as_str()),
            &format!("Changed sharing for {}", agent_label(&norm)),
        );
        self.save(&st);
        Ok(json!({
            "agent_name": saved_copy.agent_name,
            "tier": tier.as_str(),
            "shareable": true,
            "enabled": saved_copy.enabled,
            "access_mode": saved_copy.access_mode.as_str(),
            "require_signed_in": saved_copy.require_signed_in,
            "require_offline_pair": saved_copy.require_offline_pair,
            "rate_limit_rpm": saved_copy.rate_limit_rpm,
            "redact_pii": saved_copy.redact_pii,
            "custom_boundary": saved_copy.custom_boundary,
        }))
    }

    /// Emergency kill-switch: immediately pause ALL shared agents.
    pub fn kill_switch(&self) -> usize {
        let mut st = lock(&self.state);
        let mut count = 0usize;
        let now = now_ms();
        for pol in st.agent_shares.values_mut() {
            if pol.enabled {
                pol.enabled = false;
                pol.updated_at_ms = now;
                count += 1;
            }
        }
        Self::push_audit_locked(
            &mut st,
            "owner",
            "*",
            "ui",
            "kill_switch",
            "allowed",
            &format!("disabled={count}"),
            "Paused all shared agents",
        );
        self.save(&st);
        count
    }

    /// Mint a signed/bounded offline PAP pairing ticket (`aypap1.`) with optional embedded Connect ticket & PIN.
    #[allow(clippy::too_many_arguments)]
    pub fn create_offline_invite(
        &self,
        host_name: &str,
        allowed_agents: Option<Vec<String>>,
        ttl_minutes: u64,
        single_use: bool,
        pin: &str,
        connect_ticket: Option<String>,
    ) -> Result<Value, ApiError> {
        let org = self.organization_name(host_name);
        let signing_key = self
            .signing_key
            .as_ref()
            .map_err(|e| ApiError::logged("storage", "Couldn't make the invite. Restart AutoYou Connect, then try again.", e))?;
        let agents = clean_agent_grants(allowed_agents.unwrap_or_else(|| self.shared_agent_names()));
        let scopes = scopes_for_agents(&agents);
        let ttl_secs = ttl_minutes.clamp(1, 7 * 24 * 60) * 60;
        let issued_at = now_ms() / 1000;
        let expires_at = issued_at.saturating_add(ttl_secs);
        let ticket_id = format!("aypt_{}", random_hex(8));
        let nonce = format!("non_{}", random_hex(12));
        let pin_clean = pin.trim();
        let require_pin = !pin_clean.is_empty();
        let pin_hash = if require_pin { hash_pin(pin_clean, &nonce) } else { String::new() };

        let ticket = PapOfflineTicket {
            v: 1,
            protocol: PAP_OFFLINE_PROTOCOL.into(),
            poppy_version: PAP_PROTOCOL_VERSION.into(),
            ticket_id: ticket_id.clone(),
            nonce: nonce.clone(),
            organization_name: org.clone(),
            issuer: None,
            domain: None,
            host_fingerprint: self.host_fingerprint.clone(),
            host_endpoint_id: Some(self.endpoint_id.clone()),
            connect_ticket: connect_ticket.clone(),
            local_hint_url: None,
            transports: vec![
                "autoyou-connect-quic-pq".into(),
                "webrtc-dtls13-pq".into(),
                "local-pair-cpace".into(),
                "bluetooth-gatt-cpace".into(),
                "autopair-offline".into(),
            ],
            allowed_agents: agents.clone(),
            allowed_scopes: scopes.clone(),
            require_pin,
            single_use,
            issued_at,
            expires_at,
            host_ed25519_jwk: ed25519_jwk(signing_key.public_key().as_ref()),
            sig: String::new(),
        }
        .sign(|message| signing_key.sign(message).as_ref().to_vec())
        .map_err(|e| ApiError::logged("invalid", INVITE_NOT_MADE, e))?;
        let encoded = ticket.encode().map_err(|e| ApiError::logged("invalid", INVITE_NOT_MADE, e))?;
        let deep_link = ticket.deep_link().map_err(|e| ApiError::logged("invalid", INVITE_NOT_MADE, e))?;

        let mut st = lock(&self.state);
        st.issued_tickets.insert(
            nonce.clone(),
            OfflineIssuedTicket {
                ticket_id: ticket_id.clone(),
                nonce,
                allowed_agents: agents.clone(),
                allowed_scopes: scopes.clone(),
                require_pin,
                pin_hash,
                single_use,
                used: false,
                failed_pin_attempts: 0,
                issued_at,
                expires_at,
            },
        );
        // Prune expired tickets beyond 64
        let now_s = now_ms() / 1000;
        st.issued_tickets.retain(|_, t| t.expires_at > now_s);
        self.save(&st);

        Ok(json!({
            "ticket_id": ticket_id,
            "ticket": encoded,
            "deep_link": deep_link,
            "connect_ticket": connect_ticket,
            "qr": crate::qr::svg(&deep_link),
            "host_fingerprint": self.host_fingerprint,
            "organization_name": org,
            "allowed_agents": agents,
            "allowed_scopes": scopes,
            "require_pin": require_pin,
            "single_use": single_use,
            "expires_at_ms": expires_at.saturating_mul(1000),
        }))
    }

    /// Preview any pasted `aypap1.` or `autoyou-connect://pap#t=` offline ticket.
    pub fn preview_offline_ticket(&self, raw: &str) -> Result<Value, ApiError> {
        let ticket = read_ticket(raw)?;
        let now_s = now_ms() / 1000;
        Ok(json!({
            "kind": "pap-offline",
            "ticket_id": ticket.ticket_id,
            "organization_name": ticket.organization_name,
            "host_fingerprint": ticket.host_fingerprint,
            "host_endpoint_id": ticket.host_endpoint_id,
            "has_connect_ticket": ticket.connect_ticket.is_some(),
            "connect_ticket": ticket.connect_ticket,
            "allowed_agents": ticket.allowed_agents,
            "allowed_scopes": ticket.allowed_scopes,
            "transports": ticket.transports,
            "require_pin": ticket.require_pin,
            "single_use": ticket.single_use,
            "expired": ticket.expired(now_s),
            "expires_at_ms": ticket.expires_at.saturating_mul(1000),
        }))
    }

    /// Check a ticket from another device before connecting to it.
    pub fn ticket_to_redeem(&self, raw: &str) -> Result<PapOfflineTicket, ApiError> {
        let ticket = read_ticket(raw)?;
        if ticket.expired(now_ms() / 1000) {
            return Err(ApiError::new("expired", INVITE_EXPIRED));
        }
        if ticket.host_fingerprint == self.host_fingerprint {
            return Err(ApiError::invalid("This invite is for other devices. Use it on the device that should use your agents."));
        }
        if ticket.host_endpoint_id.is_none() {
            return Err(ApiError::invalid(
                "This invite comes from an AutoYou server. Connect to that server here first, then choose this device's agents \
                 on its dashboard.",
            ));
        }
        Ok(ticket)
    }

    /// Accept a ticket this device issued. `peer_id` is the device at the other
    /// end of the authenticated link, never something it says about itself.
    pub fn accept_ticket(
        &self,
        raw: &str,
        peer_id: &str,
        peer_name: &str,
        transport_mode: &str,
        pin: &str,
    ) -> Result<OfflinePapPeer, ApiError> {
        let ticket = read_ticket(raw)?;
        let now = now_ms();
        let mut st = lock(&self.state);
        // Only what was stored when the ticket was made counts from here on.
        let stored = st
            .issued_tickets
            .get_mut(&ticket.nonce)
            .filter(|_| ticket.host_fingerprint == self.host_fingerprint)
            .ok_or_else(|| ApiError::new("denied", "This invite doesn't work any more. Ask for a new one."))?;
        if stored.expires_at <= now / 1000 {
            return Err(ApiError::new("expired", INVITE_EXPIRED));
        }
        if stored.single_use && stored.used {
            return Err(ApiError::new("denied", "This invite was already used. Ask for a new one."));
        }
        if stored.require_pin {
            if stored.failed_pin_attempts >= MAX_PIN_ATTEMPTS {
                return Err(ApiError::new("denied", "Too many wrong PINs. Ask for a new invite."));
            }
            if !verify_pin(pin, &stored.nonce, &stored.pin_hash) {
                stored.failed_pin_attempts += 1;
                self.save(&st);
                return Err(ApiError::new("denied", "That PIN is wrong. Check it, then try again."));
            }
        }
        stored.used = true;
        let allowed_agents = stored.allowed_agents.clone();
        let granted_scopes = stored.allowed_scopes.clone();
        let advertised_agents = st.peers.get(peer_id).map(|p| p.advertised_agents.clone()).unwrap_or_default();
        let rec = OfflinePapPeer {
            peer_id: peer_id.to_string(),
            peer_fingerprint: fingerprint_endpoint(peer_id),
            peer_name: peer_name.trim().chars().take(96).collect(),
            transport_mode: transport_mode.trim().chars().take(64).collect(),
            allowed_agents,
            advertised_agents,
            granted_scopes,
            paired_at_ms: now,
            last_seen_ms: now,
            revoked: false,
        };
        st.peers.insert(peer_id.to_string(), rec.clone());
        Self::push_audit_locked(
            &mut st,
            peer_id,
            "_offline_pairing",
            "offline_pair",
            "redeem",
            "allowed",
            &format!("transport={transport_mode} agents={}", rec.allowed_agents.join(",")),
            &format!("{} used an agent invite", rec.peer_name),
        );
        self.save(&st);
        Ok(rec)
    }

    /// Replace the agents one paired device may use here.
    pub fn set_peer_agents(&self, peer_id: &str, agents: Vec<String>) -> Result<OfflinePapPeer, ApiError> {
        let agents = clean_agent_grants(agents);
        let mut st = lock(&self.state);
        let peer =
            st.peers.get_mut(peer_id).filter(|p| !p.revoked).ok_or_else(|| {
                ApiError::invalid("That device isn't set up to use your agents. Send it an agent invite first.")
            })?;
        peer.granted_scopes = scopes_for_agents(&agents);
        peer.allowed_agents = agents;
        let rec = peer.clone();
        Self::push_audit_locked(
            &mut st,
            peer_id,
            "_offline_pairing",
            "ui",
            "grant",
            "allowed",
            &format!("agents={}", if rec.allowed_agents.is_empty() { "none".into() } else { rec.allowed_agents.join(",") }),
            &format!("Changed the agents {} may use", rec.peer_name),
        );
        self.save(&st);
        Ok(rec)
    }

    /// Record capabilities announced by a live paired Connect peer over `PeerControl` (`pap_offline_bind`).
    pub fn record_peer_binding(
        &self,
        peer_id: &str,
        peer_name: &str,
        transport_mode: &str,
        advertised_agents: Vec<Value>,
    ) -> bool {
        let mut st = lock(&self.state);
        let now = now_ms();
        let is_new = !st.peers.contains_key(peer_id);
        let entry = st.peers.entry(peer_id.to_string()).or_insert_with(|| OfflinePapPeer {
            peer_id: peer_id.to_string(),
            peer_fingerprint: fingerprint_endpoint(peer_id),
            peer_name: peer_name.to_string(),
            transport_mode: transport_mode.to_string(),
            allowed_agents: Vec::new(),
            advertised_agents: Vec::new(),
            granted_scopes: Vec::new(),
            paired_at_ms: now,
            last_seen_ms: now,
            revoked: false,
        });
        if !entry.revoked {
            let next_name: String = peer_name.chars().take(96).collect();
            let next_transport: String = transport_mode.chars().take(64).collect();
            let next_advertised: Vec<Value> = advertised_agents.into_iter().take(49).map(|v| sanitize_pap_value(&v)).collect();
            let changed = is_new
                || entry.peer_name != next_name
                || entry.transport_mode != next_transport
                || entry.advertised_agents != next_advertised;
            entry.peer_name = next_name;
            entry.transport_mode = next_transport;
            entry.advertised_agents = next_advertised;
            entry.last_seen_ms = now;
            if changed {
                self.save(&st);
            }
            return changed;
        }
        false
    }

    pub fn revoke_peer(&self, peer_id: &str) -> bool {
        let mut st = lock(&self.state);
        let removed = if let Some(p) = st.peers.get_mut(peer_id) {
            p.revoked = true;
            true
        } else {
            false
        };
        if removed {
            Self::push_audit_locked(
                &mut st,
                peer_id,
                "_offline_pairing",
                "ui",
                "revoke",
                "allowed",
                "peer_revoked",
                "Removed a device",
            );
            self.save(&st);
        }
        removed
    }

    /// Upsert an Operations v3 approval prompt pushed from a connected `AutoYou-Server` or P2P peer.
    /// `None` when another sender already uses this id.
    pub fn record_pending_approval(&self, approval: PendingPapApproval) -> Option<PendingPapApproval> {
        let mut map = lock(&self.approvals);
        if map.get(&approval.approval_id).is_some_and(|known| known.source_id != approval.source_id) {
            return None;
        }
        if map.len() >= MAX_PENDING_APPROVALS
            && let Some(oldest) =
                map.values().min_by_key(|a| (a.status == "pending", a.created_at_ms)).map(|a| a.approval_id.clone())
        {
            map.remove(&oldest);
        }
        map.insert(approval.approval_id.clone(), approval.clone());
        Some(approval)
    }

    pub fn list_approvals(&self) -> Vec<PendingPapApproval> {
        let now = now_ms();
        let mut map = lock(&self.approvals);
        for item in map.values_mut() {
            if item.status == "pending" && item.expires_at_ms > 0 && item.expires_at_ms <= now {
                item.status = "expired".into();
            }
        }
        let mut list: Vec<PendingPapApproval> = map.values().cloned().collect();
        list.sort_by_key(|a| std::cmp::Reverse(a.created_at_ms));
        list
    }

    /// Record what a server reports about an approval it asked for. It has no say in any other.
    pub fn mark_server_result(&self, server_id: &str, approval_id: &str, status: &str) -> Option<PendingPapApproval> {
        let mut map = lock(&self.approvals);
        let item = map.get_mut(approval_id).filter(|a| a.source == "server" && a.source_id == server_id)?;
        item.status = status.chars().take(32).collect();
        Some(item.clone())
    }

    /// Record the owner's answer. Only a request that is still waiting can be answered.
    pub fn decide_approval(&self, approval_id: &str, approved: bool) -> Result<PendingPapApproval, ApiError> {
        let mut map = lock(&self.approvals);
        let item = map
            .get_mut(approval_id)
            .ok_or_else(|| ApiError::invalid("That request is no longer in the list. Whoever sent it can send it again."))?;
        if item.status == "pending" && item.expires_at_ms <= now_ms() {
            item.status = "expired".into();
        }
        if item.status != "pending" {
            return Err(ApiError::invalid(match item.status.as_str() {
                "expired" => "This request has expired. Whoever sent it can send it again.",
                "approved" | "used" => "This request was already approved.",
                "declined" => "This request was already declined.",
                _ => "This request was already answered.",
            }));
        }
        item.status = if approved { "approved" } else { "declined" }.into();
        Ok(item.clone())
    }

    /// Put a request back to waiting after the answer could not be sent.
    pub fn reopen_approval(&self, approval_id: &str) {
        if let Some(item) = lock(&self.approvals).get_mut(approval_id) {
            item.status = "pending".into();
        }
    }

    /// Spend an approval on the request it was given for. Checking and spending
    /// are one step, so two copies of a request cannot both run.
    fn claim_approval(&self, approval_id: &str, peer_id: &str, request_hash: &str) -> Option<Result<(), &'static str>> {
        let mut map = lock(&self.approvals);
        let item = map
            .get_mut(approval_id)
            .filter(|a| a.source == "peer" && a.source_id == peer_id && a.request_hash == request_hash)?;
        match item.status.as_str() {
            "approved" if item.expires_at_ms > now_ms() => {
                item.status = "used".into();
                Some(Ok(()))
            }
            "declined" => Some(Err("approval_declined")),
            "used" => Some(Err("approval_already_used")),
            _ => None,
        }
    }

    fn check_rate_limit(&self, peer_id: &str, agent_name: &str, limit_rpm: u32) -> Result<(), u64> {
        let now = Instant::now();
        let mut buckets = lock(&self.rate_buckets);
        let q = buckets.entry((peer_id.to_string(), agent_name.to_string())).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t).as_secs() >= 60) {
            q.pop_front();
        }
        if q.len() >= limit_rpm.max(1) as usize {
            let wait = q.front().map(|t| 60u64.saturating_sub(now.duration_since(*t).as_secs()).max(1)).unwrap_or(5);
            return Err(wait);
        }
        q.push_back(now);
        Ok(())
    }

    /// Evaluate an inbound offline peer invocation of a shared agent. `can_run`
    /// says whether a connected server could run it, so that the owner is never
    /// asked to approve something that cannot happen.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_incoming_invoke(
        &self,
        peer_id: &str,
        peer_name: &str,
        has_pap_scope: bool,
        agent_name: &str,
        prompt: &str,
        intent_hint: &str,
        action: &str,
        approval_id: Option<&str>,
        can_run: bool,
    ) -> InvokeEvalOutcome {
        let norm = agent_name.trim().to_ascii_lowercase();
        let prompt = clean_request_text(prompt);
        let prompt = prompt.as_str();
        let is_mutating = detect_mutating_intent(prompt, intent_hint, action);
        let intent_label = if is_mutating { "write" } else { "read" };

        if !has_pap_scope {
            self.append_audit(peer_id, &norm, "offline_peer", intent_label, "denied", "missing_pap_scope", prompt);
            return InvokeEvalOutcome::Denied {
                status_code: 403,
                error: "scope_denied",
                message: "The other device doesn't share Personal Agents with this device. Ask its owner to allow it.".into(),
            };
        }
        if !is_valid_agent_name(&norm) {
            return InvokeEvalOutcome::Denied {
                status_code: 400,
                error: "invalid_agent_name",
                message: "That isn't an agent's name. Choose an agent that the other device shares.".into(),
            };
        }
        if prompt.chars().count() > MAX_SHARED_PROMPT_CHARS {
            self.append_audit(peer_id, &norm, "offline_peer", intent_label, "denied", "prompt_too_long", prompt);
            return InvokeEvalOutcome::Denied {
                status_code: 400,
                error: "prompt_too_long",
                message: format!("That request is too long. Shorten it to {MAX_SHARED_PROMPT_CHARS} characters or fewer."),
            };
        }
        let tier = classify_agent_tier(&norm);
        if tier == PapSafetyTier::NeverShareable {
            self.append_audit(peer_id, &norm, "offline_peer", intent_label, "blocked", "never_shareable", prompt);
            return InvokeEvalOutcome::Denied {
                status_code: 403,
                error: "agent_blocked_by_safety_policy",
                message: never_shareable_reason(&norm).unwrap_or(NEVER_SHARED).into(),
            };
        }

        let (enabled_global, policy, peer_revoked, peer_allowed) = {
            let st = lock(&self.state);
            let pol = st.agent_shares.get(&norm).cloned().unwrap_or_else(|| AgentSharePolicy::default_for(&norm));
            let peer = st.peers.get(peer_id);
            let revoked = peer.is_some_and(|p| p.revoked);
            let allowed = peer.map(|p| p.allowed_agents.clone()).unwrap_or_default();
            (st.settings.enabled, pol, revoked, allowed)
        };

        if !enabled_global || !policy.enabled {
            self.append_audit(peer_id, &norm, "offline_peer", intent_label, "denied", "agent_not_shared", prompt);
            return InvokeEvalOutcome::Denied {
                status_code: 403,
                error: "agent_not_shared",
                message: format!("The other device isn't sharing its {} agent. Ask its owner to share it.", agent_label(&norm)),
            };
        }
        if peer_revoked {
            self.append_audit(peer_id, &norm, "offline_peer", intent_label, "denied", "peer_revoked", prompt);
            return InvokeEvalOutcome::Denied {
                status_code: 403,
                error: "peer_revoked",
                message: "The other device's owner removed this device. Ask them for a new agent invite.".into(),
            };
        }
        // A paired device reaches only the agents the owner chose for it; no list means none.
        if !peer_allowed.contains(&norm) {
            self.append_audit(peer_id, &norm, "offline_peer", intent_label, "denied", "offline_grant_scope_denied", prompt);
            return InvokeEvalOutcome::Denied {
                status_code: 403,
                error: "offline_grant_scope_denied",
                message: format!(
                    "This device may not use the {} agent. Ask the other device's owner to allow it.",
                    agent_label(&norm)
                ),
            };
        }
        if policy.access_mode == PapAccessMode::ReadOnly && is_mutating {
            self.append_audit(peer_id, &norm, "offline_peer", intent_label, "denied", "read_only_agent_share", prompt);
            return InvokeEvalOutcome::Denied {
                status_code: 403,
                error: "read_only_agent_share",
                message: format!(
                    "The {} agent can only look things up for this device. Ask the other device's owner if you need a change.",
                    agent_label(&norm)
                ),
            };
        }
        if let Err(retry_after) = self.check_rate_limit(peer_id, &norm, policy.rate_limit_rpm) {
            self.append_audit(
                peer_id,
                &norm,
                "offline_peer",
                intent_label,
                "rate_limited",
                &format!("retry={retry_after}s"),
                prompt,
            );
            return InvokeEvalOutcome::Denied {
                status_code: 429,
                error: "rate_limit_exceeded",
                message: format!(
                    "Too many requests. Try again in {retry_after} {}.",
                    if retry_after == 1 { "second" } else { "seconds" }
                ),
            };
        }
        if !can_run {
            self.append_audit(peer_id, &norm, "offline_peer", intent_label, "failed", "no_connected_server", prompt);
            return InvokeEvalOutcome::Denied {
                status_code: 503,
                error: "agent_unavailable",
                message: "The other device can't run its agents right now. Ask its owner to connect its AutoYou server.".into(),
            };
        }

        let needs_approval = policy.access_mode == PapAccessMode::AskEveryCall
            || (policy.access_mode == PapAccessMode::AskBeforeWrite && is_mutating);
        if needs_approval {
            let request_hash = hash_request(&norm, prompt, action);
            let claimed = approval_id.and_then(|aid| self.claim_approval(aid, peer_id, &request_hash));
            if let Some(Err(error)) = claimed {
                self.append_audit(peer_id, &norm, "offline_peer", intent_label, "denied", error, prompt);
                return InvokeEvalOutcome::Denied {
                    status_code: if error == "approval_declined" { 403 } else { 409 },
                    error,
                    message: if error == "approval_declined" {
                        "The owner declined this request.".into()
                    } else {
                        "This approval was already used. Send the request again to ask for a new one.".into()
                    },
                };
            }
            if claimed.is_none() {
                let waiting: Vec<_> = self
                    .list_approvals()
                    .into_iter()
                    .filter(|a| a.source == "peer" && a.source_id == peer_id && a.status == "pending")
                    .collect();
                // The same request keeps its one card, and one device cannot bury the owner in cards.
                if let Some(same) = waiting.iter().find(|a| a.request_hash == request_hash) {
                    return InvokeEvalOutcome::ApprovalRequired { approval: None, challenge: approval_challenge(same) };
                }
                if waiting.len() >= MAX_WAITING_PER_PEER {
                    self.append_audit(
                        peer_id,
                        &norm,
                        "offline_peer",
                        intent_label,
                        "denied",
                        "too_many_pending_approvals",
                        prompt,
                    );
                    return InvokeEvalOutcome::Denied {
                        status_code: 429,
                        error: "too_many_pending_approvals",
                        message: "The owner still has to answer earlier requests from this device. Try again after that.".into(),
                    };
                }
                let (preview, _) = scrub_pap_text(prompt, 240);
                let op_id = format!("op_{}", random_hex(8));
                let rev = format!("{}-{}", (now_ms() / 1000) + 900, random_hex(6));
                let now = now_ms();
                let terms = json!({
                    "agent_name": norm,
                    // All of it: the owner must not approve something they cannot see.
                    "request": prompt,
                    "safety_tier": tier.as_str(),
                    "access_mode": policy.access_mode.as_str(),
                    "intent": intent_label,
                    "caller": peer_name,
                    "peer_id": peer_id,
                    "offline_paired": true,
                    "prompt_preview": preview,
                    "action": action,
                });
                let agent = agent_label(&norm);
                let purpose = if is_mutating { "make a change" } else { "look something up" };
                let summary = format!("{peer_name} wants to use the {agent} agent to {purpose}.");
                let pending = PendingPapApproval {
                    approval_id: op_id.clone(),
                    source: "peer".into(),
                    source_id: peer_id.to_string(),
                    company_name: format!("Paired device · {peer_name}"),
                    domain: peer_id.to_string(),
                    agent_name: norm.clone(),
                    safety_tier: tier.as_str().into(),
                    interface: "offline_peer".into(),
                    operation_id: op_id.clone(),
                    revision: rev,
                    summary,
                    terms,
                    status: "pending".into(),
                    created_at_ms: now,
                    expires_at_ms: now.saturating_add(APPROVAL_TTL_MS),
                    request_hash,
                };
                self.record_pending_approval(pending.clone());
                self.append_audit(peer_id, &norm, "offline_peer", intent_label, "approval_required", &op_id, prompt);
                let challenge = approval_challenge(&pending);
                return InvokeEvalOutcome::ApprovalRequired { approval: Some(Box::new(pending)), challenge };
            }
        }

        InvokeEvalOutcome::Allowed(Box::new(PermittedRun {
            peer_id: peer_id.to_string(),
            agent_name: norm,
            prompt: prompt.to_string(),
            action: action.to_string(),
            intent: intent_label,
            tier,
            access_mode: policy.access_mode,
            max_response_bytes: policy.max_response_bytes,
        }))
    }

    /// Turn what the server answered into the reply for the paired device, and log it.
    pub fn finish_run(&self, run: &PermittedRun, status_code: u16, body: &Value) -> (u16, Value) {
        let audit = |decision: &str, reason: &str| {
            self.append_audit(&run.peer_id, &run.agent_name, "offline_peer", run.intent, decision, reason, &run.prompt);
        };
        if status_code != 200 {
            let error = body["error"].as_str().unwrap_or("agent_failed");
            audit("failed", error);
            let (message, _) =
                scrub_pap_text(body["message"].as_str().unwrap_or("The agent couldn't finish this request. Try again."), 512);
            return (status_code, json!({"error": error, "agent": run.agent_name, "message": message}));
        }
        let (text, redactions) = scrub_pap_text(body["text"].as_str().unwrap_or_default(), run.max_response_bytes);
        audit("allowed", &format!("redactions={redactions}"));
        let reply = json!({
            "ok": true,
            "agent": run.agent_name,
            "safety_tier": run.tier.as_str(),
            "access_mode": run.access_mode.as_str(),
            "intent": run.intent,
            "text": text,
            "dlp_redactions": redactions,
            "offline_paired": true,
        });
        (200, reply)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append_audit(
        &self,
        peer_id: &str,
        agent_name: &str,
        interface: &str,
        intent: &str,
        decision: &str,
        reason: &str,
        prompt: &str,
    ) {
        let mut st = lock(&self.state);
        Self::push_audit_locked(&mut st, peer_id, agent_name, interface, intent, decision, reason, prompt);
        self.save(&st);
    }

    #[allow(clippy::too_many_arguments)]
    fn push_audit_locked(
        st: &mut PapPersistedState,
        peer_id: &str,
        agent_name: &str,
        interface: &str,
        intent: &str,
        decision: &str,
        reason: &str,
        prompt: &str,
    ) {
        st.audit_seq = st.audit_seq.saturating_add(1);
        let (preview, _) = scrub_pap_text(prompt, 160);
        st.audit_log.push_front(PapAuditEntry {
            id: st.audit_seq,
            at_ms: now_ms(),
            peer_id: peer_id.chars().take(128).collect(),
            agent_name: agent_name.chars().take(64).collect(),
            interface: interface.chars().take(32).collect(),
            intent: intent.chars().take(32).collect(),
            decision: decision.chars().take(48).collect(),
            reason: reason.chars().take(200).collect(),
            prompt_preview: preview,
        });
        while st.audit_log.len() > MAX_AUDIT_ENTRIES {
            st.audit_log.pop_back();
        }
    }

    pub fn audit_log(&self, limit: usize) -> Vec<PapAuditEntry> {
        let st = lock(&self.state);
        st.audit_log.iter().take(limit.clamp(1, MAX_AUDIT_ENTRIES)).cloned().collect()
    }

    pub fn summary(&self) -> Value {
        let matrix = self.sharing_matrix();
        let shared_count = matrix.iter().filter(|r| r["effectively_shared"].as_bool() == Some(true)).count();
        let pending_count = self.list_approvals().into_iter().filter(|a| a.status == "pending").count();
        let st = lock(&self.state);
        let active_peers: Vec<Value> = st.peers.values().filter(|p| !p.revoked).map(|p| sanitize_pap_value(&json!(p))).collect();
        json!({
            "enabled": st.settings.enabled,
            "offline_first": st.settings.offline_first,
            "require_approval_for_writes": st.settings.require_approval_for_writes,
            "organization_name": st.settings.organization_name,
            "protocol_version": PAP_PROTOCOL_VERSION,
            "offline_protocol": PAP_OFFLINE_PROTOCOL,
            "host_fingerprint": self.host_fingerprint,
            "shared_agents_count": shared_count,
            "pending_approvals_count": pending_count,
            "offline_peers_count": active_peers.len(),
            "offline_peers": active_peers,
        })
    }

    pub fn full_status(&self) -> Value {
        let mut s = self.summary();
        if let Some(obj) = s.as_object_mut() {
            obj.insert("agents".into(), Value::Array(self.sharing_matrix()));
            obj.insert("approvals".into(), json!(self.list_approvals()));
            obj.insert("audit".into(), json!(self.audit_log(60)));
        }
        s
    }

    pub fn load_path(dir: &Path) -> PathBuf {
        dir.join("pap.json")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agents_have_everyday_names() {
        assert_eq!(agent_label("notes_agent"), "Notes");
        assert_eq!(agent_label("app_builder_agent"), "App Builder");
        assert_eq!(agent_label("my_helper"), "My helper");
    }

    #[test]
    fn record_peer_binding_only_reports_change_when_binding_differs() {
        let base = std::env::var_os("AUTOYOU_TEST_ROOT").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("ayc-pap-bind-test-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let mgr = PapManager::open(dir.clone(), "synthetic-host-id".into(), "Synthetic Host".into());

        let notes = vec![json!({"agent_name": "notes_agent", "access_mode": "ask_before_write"})];
        assert!(mgr.record_peer_binding("server:synthetic-1", "AutoYou-Server", "webrtc-dtls13-pq", notes.clone()));
        // Identical re-bind (e.g. from refresh_pap_server_bindings) must not trigger a UI state re-render loop.
        assert!(!mgr.record_peer_binding("server:synthetic-1", "AutoYou-Server", "webrtc-dtls13-pq", notes));
        // Updating advertised_agents reports a real change.
        let updated = vec![
            json!({"agent_name": "notes_agent", "access_mode": "ask_before_write"}),
            json!({"agent_name": "page_agent", "access_mode": "read_only"}),
        ];
        assert!(mgr.record_peer_binding("server:synthetic-1", "AutoYou-Server", "webrtc-dtls13-pq", updated));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
