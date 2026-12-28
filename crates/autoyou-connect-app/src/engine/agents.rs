// SPDX-License-Identifier: Apache-2.0
//! Direct personal agent exchanges use the authenticated session's identity.
//! Owner controls never pass through the peer command dispatcher.
use super::*;
use crate::local_model::Provider;
use autoyou_connect::wire::{pap::scrub_pap_text, scope};

fn string<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_default()
}
fn unavailable() -> ApiError {
    ApiError::new("denied", "Choose a connected device with Personal Agents permission.")
}
pub(super) fn label_assistant(msg: &mut Value, metadata: Option<&Value>) {
    if let Some(m) = metadata.filter(|m| m["auto_reply"] == true) {
        let name: String = string(m, "agent_display_name").trim().chars().filter(|c| !c.is_control()).take(64).collect();
        msg["assistant"] = if name.is_empty() { json!("Assistant") } else { json!(name) };
    }
}
fn local_port(body: &Value) -> Result<u16, ApiError> {
    body["port"]
        .as_u64()
        .and_then(|v| u16::try_from(v).ok())
        .filter(|v| *v >= 1024)
        .ok_or_else(|| ApiError::invalid("Choose a port from 1024 to 65535."))
}

impl Engine {
    // A direct guest must retain permission on both its current session and saved grant.
    // A joined host requires an explicit local agent grant, just like a guest.
    pub(super) fn agent_session(&self, peer: &str) -> Option<(u64, PeerSession)> {
        if peer.is_empty() || !self.pap.is_enabled() || self.pap.revoked(peer) {
            return None;
        }
        let (id, role, live) =
            lock(&self.sessions).iter().rev().find(|(_, v)| v.remote == peer).map(|(id, v)| (*id, v.role, v.peer.clone()))?;
        if role == SessionRole::Host
            && (!live.session().remote_scopes().iter().any(|s| s == scope::PAP)
                || !self
                    .node
                    .host()
                    .peers()
                    .into_iter()
                    .any(|(k, v)| k == peer && v.grant.scopes.iter().any(|s| s == scope::PAP)))
        {
            return None;
        }
        Some((id, live))
    }
    pub(super) fn agent_offers(&self, peer: &str) -> Vec<Value> {
        let mut list = self.pap.for_peer(peer);
        if self.agent_session(peer).is_some() {
            list.extend(self.library.offers(peer));
        }
        list
    }
    pub(crate) async fn agent_api(&self, v: &Value) -> Result<Value, ApiError> {
        let peer = string(v, "peer");
        let op = string(v, "op");
        let key = string(v, "agent");
        if !peer.is_empty() {
            let (_, remote) = self.agent_session(peer).ok_or_else(unavailable)?;
            if op == "ask" {
                let status = self
                    .invoke_with_preview(peer, key, string(v, "message"), &json!({"action":"ask","stream_id":v["stream_id"]}))
                    .await?;
                if status["status_code"] != 200 {
                    return Err(ApiError::new("agent", string(&status["body"], "message")));
                }
                return Ok(status["body"].clone());
            }
            if !matches!(op, "list" | "open" | "get" | "read" | "put" | "begin" | "chunk" | "cancel" | "rename" | "delete") {
                return Err(unavailable());
            }
            let (request_id, rx) = self.pap_waiter(peer);
            let msg = Envelope::new(
                MessageType::PeerControl,
                json!({"event":"connect_agent_request","request_id":request_id,"request":v}),
            );
            if let Err(e) = remote.send_envelope(&msg).await {
                lock(&self.pap_waiters).remove(&request_id);
                return Err(e.into());
            }
            let result = self.pap_wait(&request_id, rx, Duration::from_secs(20)).await?;
            if result["status_code"] != 200 {
                return Err(ApiError::new("agent", string(&result["body"], "message")));
            }
            return Ok(result["body"].clone());
        }
        // These branches are only reachable via the local owner API.
        let result = match op {
            "models" => {
                let provider: Provider =
                    serde_json::from_value(v["provider"].clone()).map_err(|_| ApiError::invalid("Choose a model service."))?;
                return Ok(json!({"models":provider.list(local_port(v)?).await?}));
            }
            "download" => {
                if v["confirm"] != true {
                    return Err(ApiError::invalid("Confirm the model download first."));
                }
                crate::local_model::pull(local_port(v)?, string(v, "name")).await?;
                return Ok(json!({"ok":true}));
            }
            "configure" => self.library.configure(v).await?,
            "ask" => self.library.ask("", key, string(v, "message"), None, Preview::local(self, v)).await?,
            "grant" => {
                if string(v, "access") != "none" && self.agent_session(string(v, "device")).is_none() {
                    return Err(unavailable());
                }
                self.library.action("", v)?
            }
            "responder" | "respond-as" => {
                let conversation = string(v, "conversation");
                let session = self
                    .assistant_session(conversation)
                    .ok_or_else(|| ApiError::invalid("Choose an online direct conversation."))?;
                if op == "respond-as" {
                    self.library.respond_as(session, conversation, key)?;
                }
                return Ok(json!({"agent":self.library.responder(session,conversation)}));
            }
            _ => self.library.action("", v)?,
        };
        if matches!(op, "configure" | "remove" | "grant") {
            self.broadcast_pap_offline_bind();
            self.emit(json!({"type":"state"}));
        }
        Ok(result)
    }

    pub(super) fn incoming_library(self: &Arc<Self>, sid: u64, peer: &str, env: &Envelope, pap: bool) {
        if peer.is_empty() {
            return;
        }
        let Some(rid) = env.str_field("request_id").filter(|v| !v.is_empty() && v.len() <= 128) else { return };
        let Some(session) = self.session(sid) else { return };
        let engine = self.clone();
        let request_id = rid.to_owned();
        let peer = peer.to_owned();
        let wants_preview = env.payload.get("preview") == Some(&Value::Bool(true));
        let request = if pap {
            json!({"op":"ask","agent":env.str_field("agent_name"),"message":env.str_field("prompt")})
        } else {
            env.payload.get("request").cloned().unwrap_or_default()
        };
        tokio::spawn(async move {
            let op = string(&request, "op");
            let key = string(&request, "agent");
            let result = if engine.agent_session(&peer).is_none_or(|(n, _)| sid != n) {
                Err(unavailable())
            } else if pap {
                let preview = Preview::remote(&engine, sid, &peer, &request_id, 8000, wants_preview);
                engine.library.ask(&peer, key, string(&request, "message"), None, preview).await
            } else {
                engine.library.action(&peer, &request)
            };
            // A session can be revoked while a model is generating.
            let result = if engine.agent_session(&peer).is_none_or(|(n, _)| n != sid) { Err(unavailable()) } else { result };
            let (status, body) = match result {
                Ok(value) if pap => {
                    engine.emit(json!({"type":"agent-update","agent":key}));
                    let (text, redactions) = scrub_pap_text(string(&value, "text"), 8000);
                    (
                        200,
                        json!({"ok":true,"text":text,"agent":key,"pending":value["pending"],"offline_paired":true,"dlp_redactions":redactions}),
                    )
                }
                Ok(value) => {
                    if matches!(op, "put" | "rename" | "delete") || (op == "chunk" && value["done"] == true) {
                        engine.emit(json!({"type":"agent-update","agent":key}));
                    }
                    (200, value)
                }
                Err(e) => (403, json!({"error":e.code,"message":e.message})),
            };
            if pap {
                engine.pap.append_audit(
                    &peer,
                    key,
                    "offline_peer",
                    "read",
                    if status == 200 { "allowed" } else { "denied" },
                    "local_agent",
                    string(&request, "message"),
                );
            }
            let event = if pap { "pap_agent_result" } else { "connect_agent_result" };
            let msg = Envelope::new(
                MessageType::PeerControl,
                json!({"event":event,"request_id":request_id,"status_code":status,"body":body}),
            );
            let _ = session.send_envelope(&msg).await;
        });
    }

    fn assistant_session(&self, peer: &str) -> Option<u64> {
        if !self.pap.is_enabled() || self.pap.revoked(peer) || peer == MY_SPACE {
            return None;
        }
        if let Some((sid, _)) = self.agent_session(peer) {
            let role = lock(&self.sessions).get(&sid)?.role;
            if self.conversation_of(role, peer) == MY_SPACE || lock(&self.presence).get(peer).is_some_and(|v| !v.is_empty()) {
                return None;
            }
            return Some(sid);
        }
        if let Some(s) = lock(&self.live_servers).get(peer) {
            return (s.server.pairing_mode == "peer_link").then_some(s.session_num);
        }
        if self.space_enabled() {
            return None;
        }
        lock(&self.live_host_sctp).get(peer).filter(|s| s.pairing_mode == "peer_link").map(|s| s.session_num)
    }
    pub(super) fn maybe_answer(self: &Arc<Self>, sid: u64, peer: &str, text: &str, packet: &Value) {
        let Some(key) = self.library.responder(sid, peer) else { return };
        let m = &packet["metadata"];
        if self.assistant_session(peer) != Some(sid)
            || !is_human_message(text, m)
            || packet["space"] == true
            || packet["attachment"].is_object()
        {
            return;
        }
        let engine = self.clone();
        let peer = peer.to_owned();
        let text = text.to_owned();
        tokio::spawn(async move {
            let result = engine.library.ask(&peer, &key, &text, Some(sid), Preview::Off).await;
            if engine.assistant_session(&peer) != Some(sid) || engine.library.responder(sid, &peer).as_deref() != Some(&key) {
                return;
            }
            let Ok(answer) = result else {
                engine.emit(
                    json!({"type":"toast","message":"The assistant could not answer. Reply yourself or check the local model."}),
                );
                return;
            };
            let (text, _) = scrub_pap_text(string(&answer, "text"), 7900);
            let name = string(&answer, "name");
            let sent = if let Some(session) = engine.session(sid) {
                let msg = Envelope::new(
                    MessageType::Chat,
                    json!({"message":text,"from_name":name,
                    "metadata":{"auto_reply":true,"auto_reply_engine":"local_server","agent_display_name":name}}),
                );
                session.send_envelope(&msg).await.is_ok()
            } else if let Some(session) = engine.server_by_session_num(sid) {
                session.send_assistant_reply(&text, name).await.is_ok()
            } else {
                false
            };
            if sent {
                let mut msg = engine.message(&engine.node.endpoint_id(), name, true, &text);
                msg["assistant"] = json!(name);
                engine.record(&peer, msg);
            } else {
                engine.emit(json!({"type":"toast","message":"The assistant reply could not be sent."}));
            }
        });
    }
}
fn is_human_message(text: &str, m: &Value) -> bool {
    !text.trim().is_empty()
        && text.chars().count() <= 4000
        && [
            "auto_reply",
            "auto_reply_engine",
            "agent_display_name",
            "is_progress",
            "is_streaming",
            "is_transcription",
            "original_message_id",
            "attachment",
            "file_id",
        ]
        .iter()
        .all(|k| m[*k].is_null() || m[*k] == false)
        && !matches!(m["source"].as_str(), Some("peer_ai" | "media_reply" | "assistant" | "system"))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn auto_reply_does_not_start_a_loop() {
        assert!(is_human_message("Hi", &json!({"source":"peer","peer_direct":true})));
        for marker in [
            json!({"auto_reply":true}),
            json!({"auto_reply":"true"}),
            json!({"auto_reply_engine":"local_server"}),
            json!({"source":"peer_ai"}),
            json!({"is_streaming":true}),
            json!({"agent_display_name":"Byte"}),
        ] {
            assert!(!is_human_message("Hi", &marker));
        }
    }
}
