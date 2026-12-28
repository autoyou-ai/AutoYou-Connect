// SPDX-License-Identifier: Apache-2.0
//! Local progress is scoped to a caller's stream_id. A remote device only sees
//! its own PAP request ID, never the UI ID or the owner's model configuration.
use super::*;
use autoyou_connect::wire::pap::scrub_pap_text;

pub(super) struct Pending {
    pub source: String,
    pub reply: tokio::sync::oneshot::Sender<Value>,
    pub preview: Option<(u64, String, usize)>,
}

pub(crate) enum Preview<'a> {
    Off,
    Local(&'a Engine, &'a str),
    Peer { engine: &'a Engine, sid: u64, peer: &'a str, request: &'a str, limit: usize },
}

fn stream_id(body: &Value) -> Option<&str> {
    body["stream_id"]
        .as_str()
        .filter(|s| (1..=80).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')))
}

// A token may span records. Keep the last word private until a delimiter makes
// it safe to scrub. Always apply the same byte cap as the completed PAP reply.
fn safe_prefix(text: &str, limit: usize) -> Option<String> {
    if text.is_empty() {
        return Some(String::new());
    }
    let (complete, _) = text.rsplit_once(char::is_whitespace)?;
    let (clean, _) = scrub_pap_text(complete, limit);
    (!clean.is_empty()).then_some(clean)
}

impl<'a> Preview<'a> {
    pub(crate) fn local(engine: &'a Engine, body: &'a Value) -> Self {
        stream_id(body).map_or(Self::Off, |id| Self::Local(engine, id))
    }

    pub(super) fn remote(engine: &'a Engine, sid: u64, peer: &'a str, request: &'a str, limit: usize, enabled: bool) -> Self {
        if enabled && (1..=128).contains(&request.len()) { Self::Peer { engine, sid, peer, request, limit } } else { Self::Off }
    }

    pub(crate) async fn send(&self, text: &str) -> Result<(), ApiError> {
        match self {
            Self::Off => {}
            Self::Local(engine, id) => engine.model_preview(id, text),
            Self::Peer { engine, sid, peer, request, limit } => {
                let Some(prefix) = safe_prefix(text, *limit) else { return Ok(()) };
                let Some((_, live)) = engine.agent_session(peer).filter(|(id, _)| id == sid) else {
                    return Err(ApiError::new("revoked", "The connection or access changed."));
                };
                let msg = Envelope::new(
                    MessageType::PeerControl,
                    json!({
                        "event":"pap_agent_progress","request_id":request,"text":prefix
                    }),
                );
                // Preview delivery is best effort. The existing final reply is authoritative.
                let _ = tokio::time::timeout(Duration::from_secs(1), live.send_envelope(&msg)).await;
            }
        }
        Ok(())
    }
}

impl Engine {
    fn model_preview(&self, id: &str, text: &str) {
        self.emit(json!({"type":"model-preview","stream_id":id,"thinking":text.is_empty(),"text":text}));
    }

    pub(super) fn want_previews(&self, rid: &str, sid: u64, body: &Value) -> bool {
        let Some(id) = stream_id(body) else { return false };
        if let Some(waiter) = lock(&self.pap_waiters).get_mut(rid) {
            waiter.preview = Some((sid, id.to_owned(), 0));
            return true;
        }
        false
    }

    pub(super) fn receive_preview(&self, sid: u64, source: &str, env: &Envelope) {
        let Some(id) = env.str_field("request_id") else { return };
        let Some(text) = env.str_field("text").filter(|s| s.len() <= 32768) else { return };
        let mut waiting = lock(&self.pap_waiters);
        let Some(w) = waiting.get_mut(id).filter(|w| w.source == source) else { return };
        let Some((expected, local, last)) = &mut w.preview else { return };
        // QUIC streams can arrive out of order. Each update is a complete prefix.
        if *expected != sid || text.len() < *last || (*last > 0 && text.len() == *last) {
            return;
        }
        *last = text.len();
        self.model_preview(local, &scrub_pap_text(text, 32768).0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_credentials_never_escape() {
        let sample = "Some text ghp_abcdefghijklmnopqr end";
        for n in 0..=sample.len() {
            let part = safe_prefix(&sample[..n], 8000).unwrap_or_default();
            assert!(!part.contains("ghp_"));
        }
        assert_eq!(safe_prefix(sample, 8000).unwrap(), "Some text [REDACTED]");
        assert_eq!(safe_prefix("First second", 8000).unwrap(), "First");
    }
}
