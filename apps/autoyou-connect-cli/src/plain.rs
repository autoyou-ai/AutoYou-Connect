// Copyright (c) 2026 OpenStorey LLC. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! What the status commands print for a person. `--json` prints every detail for scripts instead.

use autoyou_connect::wire::pap::{is_valid_agent_name, never_shareable_reason};
use autoyou_connect_app::pap::agent_label;
use serde_json::Value;

pub fn print(details: &Value, as_json: bool, lines: fn(&Value) -> Vec<String>) {
    if as_json {
        println!("{}", serde_json::to_string_pretty(details).unwrap_or_default());
    } else {
        lines(details).iter().for_each(|line| println!("{line}"));
    }
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value[key].as_str().unwrap_or_default()
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value[key].as_array().map(Vec::as_slice).unwrap_or_default()
}

fn count(n: u64, one: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {one}s") }
}

fn agents(names: &[Value]) -> String {
    let names: Vec<String> = names.iter().filter_map(Value::as_str).map(agent_label).collect();
    if names.is_empty() { "no agents".into() } else { names.join(", ") }
}

pub fn is_agent(id: &str) -> bool {
    // An empty name clears a list, as in `pap allow --agents ""`.
    let id = id.trim().to_ascii_lowercase();
    id.is_empty() || (is_valid_agent_name(&id) && never_shareable_reason(&id).is_none())
}

pub fn name(name: Option<&str>) -> &str {
    name.filter(|name| !name.is_empty()).unwrap_or("A device without a name")
}

pub fn app(id: &str) -> &str {
    match id {
        "web-workspace" => "its AutoYou pages",
        "internet" | "web-proxy" | "lan-proxy" => "its internet connection",
        app => app,
    }
}

/// What a paired device may do. `peer` only marks it as paired, so it is left out.
pub fn permissions(scopes: &[String]) -> String {
    let words: Vec<&str> = scopes
        .iter()
        .filter_map(|scope| match scope.as_str() {
            "peer" => None,
            "browser" => Some("shared apps"),
            "media" => Some("calls"),
            "control" => Some("remote control"),
            "proxy" => Some("this computer's internet"),
            "pap" => Some("Personal Agents"),
            other => Some(other),
        })
        .collect();
    if words.is_empty() { "nothing".into() } else { words.join(", ") }
}

pub fn files(items: &[Value]) -> Vec<String> {
    if items.is_empty() {
        return vec!["No files yet.".into()];
    }
    let line = |item: &Value| {
        let status = match text(item, "status") {
            "completed" if item["verified"] == true => "done and verified",
            "completed" => "done",
            other => other,
        };
        format!("{} ({}): {status}", text(item, "filename"), size(item["size"].as_u64().unwrap_or(0)))
    };
    items.iter().map(line).collect()
}

pub fn size(bytes: u64) -> String {
    match bytes {
        0..1024 => count(bytes, "byte"),
        1024..1_048_576 => format!("{:.1} KB", bytes as f64 / 1024.0),
        1_048_576..1_073_741_824 => format!("{:.1} MB", bytes as f64 / 1_048_576.0),
        _ => format!("{:.1} GB", bytes as f64 / 1_073_741_824.0),
    }
}

fn on_or_off(way: &Value, detail: &str) -> String {
    let state = if way["host_enabled"] != true {
        "off".into()
    } else if detail.is_empty() {
        "on".into()
    } else {
        format!("on, {detail}")
    };
    match way["error"].as_str() {
        Some(error) => format!("{state}. {error}"),
        None => state,
    }
}

pub fn pairing_status(status: &Value) -> Vec<String> {
    let host = &status["host_pairing"];
    let needs = match text(host, "security_mode") {
        "normal" => "nothing (Normal, no password)",
        "secure_professional" if host["password_set"] != true => {
            "a password and a 6-digit code, but you have not set them yet. To set them here and for invite links, \
             use: autoyou-connect security password-totp"
        }
        _ if host["password_set"] != true => {
            "a password, but you have not set one yet. To set it here and for invite links, \
             use: autoyou-connect security password"
        }
        "secure_professional" => "a password and a 6-digit code (Secure Professional)",
        _ => "a password (Secure)",
    };
    let (telegram, local) = (&status["telegram_link"], &status["local_pair"]);
    let (cloud, bluetooth) = (&status["cloud_pair"], &status["bluetooth_pair"]);
    let bot = match text(telegram, "host_bot_username") {
        "" => String::new(),
        name => format!("as @{name}"),
    };
    let address = match local["host_url"].as_str().unwrap_or(text(local, "bind")) {
        "" => String::new(),
        address => format!("at {address}"),
    };
    let name = match text(bluetooth, "advertised_name") {
        "" => String::new(),
        name => format!("as {name}"),
    };
    vec![
        format!("To connect in these ways, other devices need: {needs}"),
        format!("Telegram Link: {}", on_or_off(telegram, &bot)),
        format!("Local Pair: {}", on_or_off(local, &address)),
        format!("Cloud Pair: {}", on_or_off(cloud, "")),
        format!("Bluetooth Pair: {}", on_or_off(bluetooth, &name)),
        match (cloud["signed_in"] == true, text(cloud, "email")) {
            (false, _) => "AutoYou account: not signed in".into(),
            (true, "") => "AutoYou account: signed in".into(),
            (true, email) => format!("AutoYou account: signed in as {email}"),
        },
    ]
}

pub fn telegram_answer(pong: &Value) -> Vec<String> {
    let next = if pong["enrolled"] == true {
        "This device is approved, so you can connect now."
    } else if pong["approval_required"] == true {
        "Approve this device on the other one first."
    } else {
        "You can connect now."
    };
    vec![format!("@{} answered. {next}", text(pong, "host_username"))]
}

pub fn bluetooth_devices(found: &Value) -> Vec<String> {
    let devices = list(found, "targets");
    if devices.is_empty() {
        return vec!["No devices found nearby. Check that Bluetooth Pair is turned on there.".into()];
    }
    let mut lines = vec!["Nearby devices. To connect, use: autoyou-connect bluetooth --target ID".into()];
    lines.extend(devices.iter().map(|device| format!("{}  {}", text(device, "id"), text(device, "name"))));
    lines
}

pub fn agent_invite(invite: &Value) -> Vec<String> {
    let mut lines = vec![format!("This invite lets a device use: {}", agents(list(invite, "allowed_agents")))];
    if invite["require_pin"] == true {
        lines.push("The other person also needs the PIN. Send it to them separately.".into());
    }
    lines
}

pub fn allowed_agents(result: &Value) -> Vec<String> {
    let peer = &result["peer"];
    vec![format!("{} may use: {}", text(peer, "peer_name"), agents(list(peer, "allowed_agents")))]
}

pub fn shared_agents(result: &Value) -> Vec<String> {
    if list(result, "agents").is_empty() {
        return vec!["No agents available. Set up Local AI or join a server in Personal Agents.".into()];
    }
    list(result, "agents")
        .iter()
        .map(|agent| {
            let id = text(agent, "agent_name");
            let state = match text(agent, "access_mode") {
                _ if agent["shareable"] == false => "is never shared",
                _ if agent["enabled"] != true => "not shared",
                _ if agent["available"] == false => "offline",
                "read_only" => "shared, can only read",
                "ask_before_write" => "shared, asks you before changes",
                _ => "shared, asks you every time",
            };
            format!("{} ({id}): {state}", agent_label(id))
        })
        .collect()
}

pub fn agents_paused(result: &Value) -> Vec<String> {
    vec![format!("Paused {}.", count(result["disabled_count"].as_u64().unwrap_or(0), "shared agent"))]
}

pub fn agents_status(status: &Value) -> Vec<String> {
    let shared: Vec<Value> =
        list(status, "agents").iter().filter(|a| a["effectively_shared"] == true).map(|a| a["agent_name"].clone()).collect();
    let mut lines = vec![
        format!("You share: {}", agents(&shared)),
        format!("Waiting for your approval: {}", count(status["pending_approvals_count"].as_u64().unwrap_or(0), "request")),
    ];
    let peers = list(status, "offline_peers");
    if peers.is_empty() {
        lines.push("No device is set up to use your agents yet.".into());
    }
    for peer in peers {
        let (id, name) = (text(peer, "peer_id"), text(peer, "peer_name"));
        lines.push(format!("{name} may use: {}. ID: {id}", agents(list(peer, "allowed_agents"))));
    }
    lines
}

pub fn agent_activity(result: &Value) -> Vec<String> {
    let events = list(result, "events");
    if events.is_empty() {
        return vec!["Nothing yet.".into()];
    }
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    events.iter().map(|event| activity_line(event, now)).collect()
}

fn activity_line(event: &Value, now_ms: u64) -> String {
    let when = match now_ms.saturating_sub(event["at_ms"].as_u64().unwrap_or(0)) / 60_000 {
        0 => "just now".into(),
        minutes @ 1..60 => format!("{} ago", count(minutes, "minute")),
        minutes @ 60..1440 => format!("{} ago", count(minutes / 60, "hour")),
        minutes => format!("{} ago", count(minutes / 1440, "day")),
    };
    let agent = agent_label(text(event, "agent_name"));
    let what = match text(event, "intent") {
        "kill_switch" => "You paused all shared agents".into(),
        "policy_update" => format!("You changed sharing for {agent}"),
        "redeem" => "A device used an agent invite".into(),
        "grant" => "You changed the agents a device may use".into(),
        "revoke" => "You removed a device".into(),
        "approval" => format!("You answered a request for {agent}"),
        "write" => format!("{agent}: make a change"),
        _ => format!("{agent}: look something up"),
    };
    let result = match text(event, "decision") {
        "allowed" | "approved" => "",
        "declined" => ", declined",
        "approval_required" => ", waiting for approval",
        "rate_limited" => ", too many requests",
        "failed" => ", failed",
        _ => ", not allowed",
    };
    format!("{when}: {what}{result}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pairing_status_reads_as_sentences() {
        let status = json!({
            "host_pairing": {"security_mode": "secure", "password_set": false},
            "telegram_link": {"host_enabled": true, "host_bot_username": "example_bot"},
            "local_pair": {"host_enabled": false, "bind": "0.0.0.0:0"},
            "cloud_pair": {"host_enabled": true, "error": "Sign in again.", "signed_in": false},
            "bluetooth_pair": {"host_enabled": true, "advertised_name": ""},
        });
        let lines = pairing_status(&status);
        assert!(lines[0].contains("you have not set one yet"));
        assert_eq!(
            lines[1..],
            [
                "Telegram Link: on, as @example_bot",
                "Local Pair: off",
                "Cloud Pair: on. Sign in again.",
                "Bluetooth Pair: on",
                "AutoYou account: not signed in",
            ]
        );
    }

    #[test]
    fn agents_and_activity_use_everyday_words() {
        let shares = json!({"agents": [
            {"agent_name": "notes_agent", "shareable": true, "enabled": true, "access_mode": "ask_before_write"},
            {"agent_name": "admin_agent", "shareable": false, "enabled": false, "access_mode": "disabled"},
        ]});
        assert_eq!(
            shared_agents(&shares),
            ["Notes (notes_agent): shared, asks you before changes", "Admin (admin_agent): is never shared"]
        );
        let event = json!({"at_ms": 0, "agent_name": "notes_agent", "intent": "write", "decision": "denied"});
        assert_eq!(activity_line(&event, 2 * 60_000), "2 minutes ago: Notes: make a change, not allowed");
        assert_eq!(agents_paused(&json!({"disabled_count": 1})), ["Paused 1 shared agent."]);
        assert_eq!(bluetooth_devices(&json!({"targets": []})).len(), 1);
        assert!(
            is_agent(" Notes_Agent") && is_agent("") && is_agent("custom_helper") && !is_agent("admin_agent") && !is_agent("*")
        );
    }

    #[test]
    fn lists_use_words_instead_of_internal_names() {
        let scopes = ["peer", "chat", "browser", "proxy"].map(String::from);
        assert_eq!(permissions(&scopes), "chat, shared apps, this computer's internet");
        assert_eq!(permissions(&["peer".into()]), "nothing");
        assert_eq!((app("web-workspace"), app("photos")), ("its AutoYou pages", "photos"));
        assert_eq!((name(None), name(Some("Studio"))), ("A device without a name", "Studio"));
        let file = json!({"filename": "trip.zip", "size": 1_572_864, "status": "completed", "verified": true});
        assert_eq!(files(&[file]), ["trip.zip (1.5 MB): done and verified"]);
        assert_eq!(files(&[]), ["No files yet."]);
    }
}
