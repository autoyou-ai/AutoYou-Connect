// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Personal Agent Protocol (PAP / Poppy v1.0) offline pairing & safe agent
//! sharing primitives for AutoYou Connect.
//!
//! Pure, IO-free, WASM-safe contract shared across the Rust desktop app, CLI,
//! UniFFI mobile shells, and Chrome companion. Mirrors
//! `AutoYou-Server/shared/pap/agent_sharing.py` and `offline_pairing.py`.

use crate::ProtocolError;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

pub const PAP_PROTOCOL_VERSION: &str = "1.0";
pub const PAP_OFFLINE_PROTOCOL: &str = "autoyou-offline-pair/1.0";
pub const PAP_TICKET_PREFIX: &str = "aypap1.";
pub const PAP_DEEP_LINK_PREFIX: &str = "autoyou-connect://pap#t=";
const MAX_PAP_TICKET_BYTES: usize = 16 * 1024;

/// Four immutable safety tiers for `autoyou_agents` shared over PAP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PapSafetyTier {
    /// Read-oriented informational/creative agents safe for opt-in sharing.
    PublicSafe,
    /// Personal workspace agents requiring authenticated/paired trust; writes need Operations v3 approval.
    PersonalScoped,
    /// Files, shell, coding, browser, financial, or custom agents; human approval every call.
    HighRiskGated,
    /// Hard-blocked security, admin, remote desktop, and recursive `pap_agent` — never shareable.
    NeverShareable,
}

impl PapSafetyTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PublicSafe => "public_safe",
            Self::PersonalScoped => "personal_scoped",
            Self::HighRiskGated => "high_risk_gated",
            Self::NeverShareable => "never_shareable",
        }
    }
}

/// Access control policy for a shared agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum PapAccessMode {
    #[default]
    Disabled,
    ReadOnly,
    AskBeforeWrite,
    AskEveryCall,
}

impl PapAccessMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::ReadOnly => "read_only",
            Self::AskBeforeWrite => "ask_before_write",
            Self::AskEveryCall => "ask_every_call",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "disabled" => Some(Self::Disabled),
            "read_only" => Some(Self::ReadOnly),
            "ask_before_write" => Some(Self::AskBeforeWrite),
            "ask_every_call" => Some(Self::AskEveryCall),
            _ => None,
        }
    }
}

/// Built-in AutoYou agents paired with their immutable safety tier and friendly label.
pub const BUILTIN_AGENT_CATALOG: &[(&str, &str, PapSafetyTier)] = &[
    // Tier 1: Public safe
    ("page_agent", "Page Agent", PapSafetyTier::PublicSafe),
    ("profile_agent", "Profile", PapSafetyTier::PublicSafe),
    ("website_agent", "Website Agent", PapSafetyTier::PublicSafe),
    ("education_agent", "Education Agent", PapSafetyTier::PublicSafe),
    ("games_agent", "Games", PapSafetyTier::PublicSafe),
    ("skills_agent", "Skills Agent", PapSafetyTier::PublicSafe),
    // Tier 2: Personal scoped
    ("notes_agent", "Notes Agent", PapSafetyTier::PersonalScoped),
    ("tasks_agent", "Tasks Agent", PapSafetyTier::PersonalScoped),
    ("reminders_agent", "Reminders", PapSafetyTier::PersonalScoped),
    ("diary_agent", "Diary", PapSafetyTier::PersonalScoped),
    ("memory_agent", "Memory Agent", PapSafetyTier::PersonalScoped),
    ("organizer_agent", "Organizer Agent", PapSafetyTier::PersonalScoped),
    ("prompts_agent", "Prompts Agent", PapSafetyTier::PersonalScoped),
    ("music_agent", "Music", PapSafetyTier::PersonalScoped),
    ("media_agent", "Media", PapSafetyTier::PersonalScoped),
    ("media_generation_agent", "Media Generation Agent", PapSafetyTier::PersonalScoped),
    ("internet_agent", "Internet Agent", PapSafetyTier::PersonalScoped),
    ("assistant_agent", "Assistant Agent", PapSafetyTier::PersonalScoped),
    ("hosting_agent", "Hosting Agent", PapSafetyTier::PersonalScoped),
    ("app_builder_agent", "App Builder", PapSafetyTier::PersonalScoped),
    // Tier 3: High-risk gated
    ("files_agent", "Files Agent", PapSafetyTier::HighRiskGated),
    ("browser_agent", "Browser Agent", PapSafetyTier::HighRiskGated),
    ("proxy_agent", "Web Access Agent", PapSafetyTier::HighRiskGated),
    ("location_agent", "Location Agent", PapSafetyTier::HighRiskGated),
    ("backup_agent", "Backup Agent", PapSafetyTier::HighRiskGated),
    ("voice_training_agent", "Voice Training Agent", PapSafetyTier::HighRiskGated),
    ("model_picker_agent", "Model Picker Agent", PapSafetyTier::HighRiskGated),
    ("hermes_agent", "Hermes Agent", PapSafetyTier::HighRiskGated),
    ("openclaw_agent", "OpenClaw Agent", PapSafetyTier::HighRiskGated),
    ("data_collector_agent", "Data Collector Agent", PapSafetyTier::HighRiskGated),
    ("fine_tuning_agent", "Fine Tuning Agent", PapSafetyTier::HighRiskGated),
    ("donation_agent", "Donation Agent", PapSafetyTier::HighRiskGated),
    ("earnings_agent", "Earnings Agent", PapSafetyTier::HighRiskGated),
    ("ads_watching_agent", "Ads Watching Agent", PapSafetyTier::HighRiskGated),
    ("build_prompt_agent", "Prompt Builder", PapSafetyTier::HighRiskGated),
    ("agent_builder_agent", "Agent Builder Agent", PapSafetyTier::HighRiskGated),
    ("coding_agent", "Coding Agent", PapSafetyTier::HighRiskGated),
    ("pi_agent", "Pi Agent", PapSafetyTier::HighRiskGated),
    ("cli_agent", "Command Line Agent", PapSafetyTier::HighRiskGated),
    ("claude_cli_agent", "Claude Command Line Agent", PapSafetyTier::HighRiskGated),
    ("codex_desktop_agent", "Codex Desktop Agent", PapSafetyTier::HighRiskGated),
    ("claude_desktop_agent", "Claude Desktop Agent", PapSafetyTier::HighRiskGated),
    ("antigravity_agent", "Antigravity Agent", PapSafetyTier::HighRiskGated),
    // Tier 4: Hard-blocked (never shareable)
    ("admin_agent", "Admin Agent", PapSafetyTier::NeverShareable),
    ("mac_security_agent", "macOS Security Agent", PapSafetyTier::NeverShareable),
    ("win_security_agent", "Windows Security Agent", PapSafetyTier::NeverShareable),
    ("remote_desktop_agent", "Remote Desktop Agent", PapSafetyTier::NeverShareable),
    ("client_browser_control_agent", "In-App Browser Agent", PapSafetyTier::NeverShareable),
    ("pap_agent", "Personal Agents", PapSafetyTier::NeverShareable),
];

/// Classify any built-in or custom agent name into its immutable PAP safety tier.
/// Unknown agents always fail safe to [`PapSafetyTier::HighRiskGated`].
pub fn classify_agent_tier(agent_name: &str) -> PapSafetyTier {
    let norm = agent_name.trim().to_ascii_lowercase();
    BUILTIN_AGENT_CATALOG
        .iter()
        .find(|(name, _, _)| *name == norm)
        .map(|(_, _, tier)| *tier)
        .unwrap_or(PapSafetyTier::HighRiskGated)
}

pub fn never_shareable_reason(agent_name: &str) -> Option<&'static str> {
    match agent_name.trim().to_ascii_lowercase().as_str() {
        "admin_agent" => Some("This agent can change an AutoYou server's settings and security, so it is never shared."),
        "mac_security_agent" => Some("This agent can see what the apps on a Mac do online, so it is never shared."),
        "win_security_agent" => Some("This agent can see what the apps on a Windows PC do online, so it is never shared."),
        "remote_desktop_agent" => Some("This agent can see the screen, click and type on a computer, so it is never shared."),
        "client_browser_control_agent" => Some("This agent can control the browser in an AutoYou app, so it is never shared."),
        "pap_agent" => Some("This agent contacts other agents and services, so sharing it could send requests in circles."),
        _ => None,
    }
}

pub fn is_valid_agent_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if !(2..=64).contains(&bytes.len()) || !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

/// Optional PAP offline-pairing extension embedded inside a `ConnectTicket` (`ayc1.`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PapTicketMetadata {
    pub version: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_agents: Vec<String>,
    #[serde(default)]
    pub offline_only: bool,
    #[serde(default)]
    pub require_approval: bool,
}

impl PapTicketMetadata {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.version != PAP_PROTOCOL_VERSION
            || self.protocol != PAP_OFFLINE_PROTOCOL
            || self.shared_agents.len() > 24
            || self
                .shared_agents
                .iter()
                .any(|a| !is_valid_agent_name(a) || classify_agent_tier(a) == PapSafetyTier::NeverShareable)
        {
            return Err(ProtocolError::InvalidEnvelope);
        }
        Ok(())
    }
}

/// Separates ticket signatures from anything else the host's key could sign.
const PAP_TICKET_SIGNING_DOMAIN: &[u8] = b"AutoYou-PAP-Offline-Ticket-v1\0";

/// Standalone Offline PAP Pairing Ticket (`aypap1.<base64url>`), signed by the host.
/// Interoperable with `AutoYou-Server/shared/pap/offline_pairing.py`.
///
/// This crate does no cryptography beyond hashing, so [`Self::sign`] and
/// [`Self::decode`] take the Ed25519 step from the caller. There is no way to
/// read a ticket without checking its signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PapOfflineTicket {
    pub v: u8,
    pub protocol: String,
    pub poppy_version: String,
    pub ticket_id: String,
    pub nonce: String,
    pub organization_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    /// First half of the SHA-256 of the host's Ed25519 public key, in hex.
    pub host_fingerprint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_endpoint_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_hint_url: Option<String>,
    #[serde(default)]
    pub transports: Vec<String>,
    #[serde(default)]
    pub allowed_agents: Vec<String>,
    #[serde(default)]
    pub allowed_scopes: Vec<String>,
    #[serde(default)]
    pub require_pin: bool,
    #[serde(default = "default_true")]
    pub single_use: bool,
    pub issued_at: u64,
    pub expires_at: u64,
    pub host_ed25519_jwk: Value,
    #[serde(default)]
    pub sig: String,
}

/// The public-key fields for a host's raw Ed25519 public key.
pub fn ed25519_jwk(public_key: &[u8]) -> Value {
    serde_json::json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(public_key)})
}

fn ed25519_from_jwk(jwk: &Value) -> Option<Vec<u8>> {
    if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
        return None;
    }
    URL_SAFE_NO_PAD.decode(jwk["x"].as_str()?).ok().filter(|key| key.len() == 32)
}

/// Canonical 32-hex-char fingerprint of a host's Ed25519 public key.
pub fn fingerprint_public_key(public_key: &[u8]) -> String {
    hex_prefix(&Sha256::digest(public_key))
}

/// JSON with sorted keys and no spaces, the bytes both sides sign.
/// Sorted here because a dependency can switch `serde_json` to insertion order.
fn write_canonical(value: &Value, out: &mut String) {
    match value {
        Value::Object(map) => {
            let mut entries: Vec<_> = map.iter().collect();
            entries.sort_by_key(|(key, _)| key.as_str());
            out.push('{');
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                out.push_str(&Value::String(key.clone()).to_string());
                out.push(':');
                write_canonical(item, out);
            }
            out.push('}');
        }
        Value::Array(items) => {
            out.push('[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        other => out.push_str(&other.to_string()),
    }
}

fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

/// The bytes a ticket's signature covers: every field that is present except `sig`.
fn signing_input(document: &Value) -> Vec<u8> {
    let mut unsigned = document.clone();
    if let Some(map) = unsigned.as_object_mut() {
        map.remove("sig");
    }
    [PAP_TICKET_SIGNING_DOMAIN, canonical_json(&unsigned).as_bytes()].concat()
}

fn default_true() -> bool {
    true
}

impl PapOfflineTicket {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.v != 1
            || self.protocol != PAP_OFFLINE_PROTOCOL
            || self.poppy_version != PAP_PROTOCOL_VERSION
            || self.ticket_id.is_empty()
            || self.ticket_id.len() > 64
            || self.nonce.is_empty()
            || self.nonce.len() > 128
            || self.organization_name.is_empty()
            || self.organization_name.len() > 128
            || self.host_fingerprint.len() < 16
            || self.host_fingerprint.len() > 64
            || self.allowed_agents.len() > 24
            || self
                .allowed_agents
                .iter()
                .any(|a| !is_valid_agent_name(a) || classify_agent_tier(a) == PapSafetyTier::NeverShareable)
            || self.allowed_scopes.len() > 32
            || self.expires_at <= self.issued_at
        {
            return Err(ProtocolError::InvalidEnvelope);
        }
        Ok(())
    }

    pub fn expired(&self, now_secs: u64) -> bool {
        self.expires_at <= now_secs
    }

    /// Sign the ticket with the host's key. `sign` returns the Ed25519 signature of the bytes it gets.
    pub fn sign(mut self, sign: impl FnOnce(&[u8]) -> Vec<u8>) -> Result<Self, ProtocolError> {
        self.validate()?;
        let document = serde_json::to_value(&self).map_err(|_| ProtocolError::InvalidEnvelope)?;
        self.sig = URL_SAFE_NO_PAD.encode(sign(&signing_input(&document)));
        Ok(self)
    }

    pub fn encode(&self) -> Result<String, ProtocolError> {
        self.validate()?;
        if self.sig.is_empty() {
            return Err(ProtocolError::InvalidEnvelope);
        }
        let document = serde_json::to_value(self).map_err(|_| ProtocolError::InvalidEnvelope)?;
        Ok(format!("{PAP_TICKET_PREFIX}{}", URL_SAFE_NO_PAD.encode(canonical_json(&document))))
    }

    pub fn deep_link(&self) -> Result<String, ProtocolError> {
        Ok(format!("{PAP_DEEP_LINK_PREFIX}{}", self.encode()?))
    }

    /// Read a ticket or its link and check that its host signed exactly this text.
    /// `verify` gets the public key, the signed bytes and the signature.
    pub fn decode(raw: &str, verify: impl FnOnce(&[u8], &[u8], &[u8]) -> bool) -> Result<Self, ProtocolError> {
        let trimmed = raw.trim();
        let body = if let Some(idx) = trimmed.to_ascii_lowercase().find("#t=") {
            &trimmed[idx + 3..]
        } else if let Some(idx) = trimmed.to_ascii_lowercase().find("?t=") {
            &trimmed[idx + 3..]
        } else {
            trimmed
        };
        let payload = body.strip_prefix(PAP_TICKET_PREFIX).ok_or(ProtocolError::UnsupportedVersion)?;
        if payload.len() > MAX_PAP_TICKET_BYTES {
            return Err(ProtocolError::FrameTooLarge);
        }
        let bytes = URL_SAFE_NO_PAD.decode(payload).map_err(|_| ProtocolError::InvalidEnvelope)?;
        // The checked document is the one that is read, unknown fields included.
        let document: Value = serde_json::from_slice(&bytes).map_err(|_| ProtocolError::InvalidEnvelope)?;
        let signed = signing_input(&document);
        let ticket: Self = serde_json::from_value(document).map_err(|_| ProtocolError::InvalidEnvelope)?;
        ticket.validate()?;
        let public_key = ed25519_from_jwk(&ticket.host_ed25519_jwk).ok_or(ProtocolError::InvalidEnvelope)?;
        let signature = URL_SAFE_NO_PAD.decode(&ticket.sig).map_err(|_| ProtocolError::InvalidEnvelope)?;
        if ticket.host_fingerprint != fingerprint_public_key(&public_key)
            || signature.len() != 64
            || !verify(&public_key, &signed, &signature)
        {
            return Err(ProtocolError::InvalidEnvelope);
        }
        Ok(ticket)
    }
}

fn hex_prefix(digest: &[u8]) -> String {
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// Canonical 32-hex-char fingerprint for a host/peer endpoint id.
pub fn fingerprint_endpoint(endpoint_id: &str) -> String {
    hex_prefix(&Sha256::digest(endpoint_id.as_bytes()))
}

/// Longest request a shared agent accepts, so the owner can read all of it.
pub const MAX_SHARED_PROMPT_CHARS: usize = 4000;

/// Replace control and text-direction characters, which can hide part of a request from the owner.
pub fn clean_request_text(text: &str) -> String {
    let hidden = |c: char| matches!(c, '\u{0}'..='\u{8}' | '\u{b}'..='\u{1f}' | '\u{7f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    text.chars().map(|c| if hidden(c) { ' ' } else { c }).collect::<String>().trim().to_string()
}

/// Deterministically detect mutating / state-changing intent in a shared-agent prompt.
pub fn detect_mutating_intent(prompt: &str, intent_hint: &str, action: &str) -> bool {
    let hint = intent_hint.trim().to_ascii_lowercase();
    if matches!(hint.as_str(), "write" | "mutate" | "execute" | "action" | "delete" | "create" | "update") {
        return true;
    }
    let combined = format!("{action} {prompt}").to_ascii_lowercase();
    // The same words as `_MUTATING_INTENT_RE` in AutoYou-Server/shared/pap/agent_sharing.py.
    const VERBS: &[&str] = &[
        "delete",
        "remove",
        "erase",
        "drop",
        "purge",
        "wipe",
        "clear",
        "reset",
        "destroy",
        "truncate",
        "create",
        "add",
        "new",
        "write",
        "save",
        "store",
        "append",
        "insert",
        "post",
        "publish",
        "upload",
        "edit",
        "update",
        "modify",
        "change",
        "rename",
        "move",
        "replace",
        "overwrite",
        "patch",
        "set",
        "send",
        "email",
        "message",
        "notify",
        "broadcast",
        "share",
        "grant",
        "revoke",
        "invite",
        "schedule",
        "cancel",
        "book",
        "order",
        "pay",
        "buy",
        "purchase",
        "transfer",
        "withdraw",
        "run",
        "exec",
        "execute",
        "launch",
        "start",
        "stop",
        "restart",
        "kill",
        "install",
        "uninstall",
        "remind",
        "turn",
        "switch",
        "enable",
        "disable",
        "reply",
        "forward",
        "call",
        "import",
        "commit",
        "push",
        "merge",
        "deploy",
        "build",
        "compile",
        "download",
        "export",
        "backup",
        "restore",
    ];
    combined.split(|c: char| !c.is_ascii_alphanumeric()).any(|word| VERBS.contains(&word))
}

/// Keys forbidden by PAP Spec §10.2 from crossing peer links, UI summaries, or logs.
const FORBIDDEN_PAP_KEYS: &[&str] = &[
    "access_token",
    "refresh_token",
    "id_token",
    "device_code",
    "client_secret",
    "client_assertion",
    "code_verifier",
    "authorization_code",
    "authorization",
    "dpop",
    "dpop_jkt",
    "private_key",
    "private_jwk",
    "poppy_session",
    "delegation_jwt",
    "session_jwt",
    "cookie",
    "set_cookie",
    "password",
    "passwd",
    "totp_secret",
    "hmac_secret",
    "pin_hash",
];

/// Recursively strip PAP Spec §10.2 secrets from any JSON value.
pub fn sanitize_pap_value(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let kl = k.to_ascii_lowercase();
                if FORBIDDEN_PAP_KEYS.contains(&kl.as_str()) || kl.contains("secret") || kl.contains("private_key") || kl == "d" {
                    continue;
                }
                out.insert(k.clone(), sanitize_pap_value(v));
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(items.iter().map(sanitize_pap_value).collect()),
        other => other.clone(),
    }
}

/// Scrub inline bearer tokens, PEM keys, API keys, and home paths from text output.
pub fn scrub_pap_text(input: &str, max_bytes: usize) -> (String, usize) {
    let mut text = input.to_string();
    let mut redactions = 0usize;
    while let Some(pos) = text.find("-----BEGIN ") {
        let end = text[pos..]
            .find("-----END ")
            .and_then(|rel| text[pos + rel + 9..].find("-----").map(|tail| pos + rel + 9 + tail + 5))
            .unwrap_or(text.len());
        text.replace_range(pos..end, "[REDACTED_PRIVATE_KEY]");
        redactions += 1;
    }
    // Shortest secret after each marker. Key prefixes also occur in words such as "task-list".
    for (marker, shortest) in
        [("Bearer ", 1), ("DPoP ", 1), ("otpauth://", 1), ("sk-", 16), ("ghp_", 16), ("xoxb-", 10), ("AIza", 16)]
    {
        let mut from = 0;
        while let Some(pos) = text[from..].find(marker).map(|rel| from + rel) {
            let after = pos + marker.len();
            let end = text[after..]
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == ',' || c == ';')
                .map(|rel| after + rel)
                .unwrap_or(text.len());
            let inside_word = text[..pos].chars().next_back().is_some_and(char::is_alphanumeric);
            if end - after < shortest || (shortest > 1 && inside_word) {
                from = after;
                continue;
            }
            text.replace_range(pos..end, "[REDACTED]");
            from = pos + "[REDACTED]".len();
            redactions += 1;
        }
    }
    if max_bytes > 0 && text.len() > max_bytes {
        let mut cut = max_bytes;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("\n[This answer was too long, so the end is missing.]");
    }
    (text, redactions)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn safety_tiers_hard_block_privileged_and_default_unknown_to_high_risk() {
        assert_eq!(classify_agent_tier("admin_agent"), PapSafetyTier::NeverShareable);
        assert_eq!(classify_agent_tier("pap_agent"), PapSafetyTier::NeverShareable);
        assert_eq!(classify_agent_tier("remote_desktop_agent"), PapSafetyTier::NeverShareable);
        assert_eq!(classify_agent_tier("notes_agent"), PapSafetyTier::PersonalScoped);
        assert_eq!(classify_agent_tier("page_agent"), PapSafetyTier::PublicSafe);
        assert_eq!(classify_agent_tier("cli_agent"), PapSafetyTier::HighRiskGated);
        assert_eq!(classify_agent_tier("custom_unknown_agent"), PapSafetyTier::HighRiskGated);
        assert_eq!(BUILTIN_AGENT_CATALOG.len(), 49);
    }

    /// Written by AutoYou Server; `test_pap_offline_ticket_vector.py` there holds the same text.
    const SERVER_TICKET: &str = include_str!("pap_ticket_vector.txt");

    #[test]
    fn server_ticket_is_read_and_written_the_same_way() {
        let ticket = PapOfflineTicket::decode(SERVER_TICKET, |key, message, signature| {
            assert_eq!((key.len(), signature.len()), (32, 64));
            assert!(message.starts_with(b"AutoYou-PAP-Offline-Ticket-v1\0{\"allowed_agents\":[\"notes_agent\""));
            true
        })
        .unwrap();
        assert_eq!(ticket.organization_name, "Synthetic \"Café\"\t\u{1f3e0}");
        assert_eq!(ticket.issuer.as_deref(), Some("https://pap.example.com"));
        assert_eq!(ticket.encode().unwrap(), SERVER_TICKET.trim());
        let signed_again = ticket.clone().sign(|_| URL_SAFE_NO_PAD.decode(&ticket.sig).unwrap()).unwrap();
        assert_eq!(signed_again, ticket);
        assert_eq!(PapOfflineTicket::decode(&ticket.deep_link().unwrap(), |_, _, _| true).unwrap(), ticket);
    }

    #[test]
    fn unsigned_forged_and_never_shareable_tickets_are_refused() {
        assert!(PapOfflineTicket::decode(SERVER_TICKET, |_, _, _| false).is_err());
        let ticket = PapOfflineTicket::decode(SERVER_TICKET, |_, _, _| true).unwrap();
        for change in ["sig", "fingerprint", "agent"] {
            let mut altered = ticket.clone();
            match change {
                "sig" => altered.sig = String::new(),
                "fingerprint" => altered.host_fingerprint = "0".repeat(32),
                _ => altered.allowed_agents.push("admin_agent".into()),
            }
            let refused = altered.encode().map(|raw| PapOfflineTicket::decode(&raw, |_, _, _| true).is_err()).unwrap_or(true);
            assert!(refused, "{change}");
        }
    }

    #[test]
    fn request_text_keeps_nothing_hidden() {
        assert_eq!(clean_request_text(" list\u{202e}notes\u{7}\n now "), "list notes \n now");
    }

    #[test]
    fn sanitize_strips_all_spec_10_2_secrets_and_scrubs_text() {
        let raw = json!({
            "agent": "notes_agent",
            "access_token": "tok_secret",
            "refresh_token": "rt_secret",
            "dpop_jkt": "jkt_secret",
            "nested": {"password": "pw", "safe": "ok"}
        });
        let clean = sanitize_pap_value(&raw);
        assert!(clean.get("access_token").is_none());
        assert!(clean.get("refresh_token").is_none());
        assert!(clean["nested"].get("password").is_none());
        assert_eq!(clean["nested"]["safe"], "ok");

        let (scrubbed, n) = scrub_pap_text("token Bearer abc123 and sk-1234567890abcdef123456", 512);
        assert!(!scrubbed.contains("abc123"));
        assert!(!scrubbed.contains("sk-12345"));
        assert!(n >= 2);
        assert_eq!(scrub_pap_text("Your task-list is risk-free", 512), ("Your task-list is risk-free".into(), 0));
    }

    #[test]
    fn mutating_intent_detection_catches_writes_and_allows_reads() {
        assert!(!detect_mutating_intent("List my notes from yesterday", "read", ""));
        assert!(detect_mutating_intent("Delete my grocery note", "", ""));
        assert!(detect_mutating_intent("Create a reminder for 5pm", "", ""));
        assert!(detect_mutating_intent("Show status", "write", ""));
    }
}
