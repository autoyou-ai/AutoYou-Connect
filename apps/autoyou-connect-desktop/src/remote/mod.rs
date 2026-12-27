// SPDX-License-Identifier: Apache-2.0

//! A host selects one display on the local machine. The other endpoint
//! must accept before a capture thread starts. Desktop commands are only
//! registered with the packaged window, never the loopback HTTP API.
mod capture;
mod input;
mod sound;
#[cfg(test)]
mod tests;
mod worker;

use super::{Shared, lock};
use autoyou_connect::{
    PeerSession,
    wire::{
        MessageType,
        desktop::DesktopEvent,
        endpoint_bytes,
        envelope::Envelope,
        media::{Codec, MediaFrame, MediaKind},
        scope,
    },
};
use autoyou_connect_app::{
    Engine,
    desktop::{Admission, CallIdentity, DesktopReceiver},
};
use capture::Display;
use serde_json::{Value, json};
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::SyncSender,
    },
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Offering(Display),
    Invited,
    Hosting,
    Viewing,
}

struct Active {
    session: u64,
    peer: PeerSession,
    source: u64,
    mode: Mode,
    control: bool,
    audio: bool,
    stop: Arc<AtomicBool>,
    local: Instant,
    remote: Instant,
    pulse: Instant,
    input: Option<SyncSender<worker::Input>>,
    audio_out: Option<SyncSender<sound::Packet>>,
    sequence: [u64; 2],
    latest: Vec<u8>,
}

impl Drop for Active {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

impl Active {
    fn new(session: u64, peer: PeerSession, source: u64, mode: Mode, control: bool, audio: bool) -> Self {
        let now = Instant::now();
        Self {
            session,
            peer,
            source,
            mode,
            control,
            audio,
            stop: Arc::new(AtomicBool::new(false)),
            local: now,
            remote: now,
            pulse: now,
            input: None,
            audio_out: None,
            sequence: [0; 2],
            latest: Vec::new(),
        }
    }

    fn expired(&self) -> bool {
        let pending = matches!(self.mode, Mode::Offering(_) | Mode::Invited);
        self.stop.load(Ordering::Acquire)
            || !self.peer.permits(scope::MEDIA)
            || self.local.elapsed() > Duration::from_secs(8)
            || self.remote.elapsed() > Duration::from_secs(if pending { 45 } else { 8 })
    }

    fn state(&self) -> Value {
        let mode = match self.mode {
            Mode::Offering(_) => "offering",
            Mode::Invited => "invited",
            Mode::Hosting => "hosting",
            Mode::Viewing => "viewing",
        };
        json!({"mode":mode,"source":self.source.to_string(),"session":self.session,"peer":self.peer.remote_id(),
            "control":self.control,"audio":self.audio})
    }

    fn signal(&self, op: &str) -> Envelope {
        Envelope::new(
            MessageType::VoiceCallControl,
            json!({"event":"connect_desktop","v":1,"action":op,
            "control_id":self.source.to_string(),"control":self.control,"audio":self.audio}),
        )
    }

    fn notify(&self, op: &str) {
        let peer = self.peer.clone();
        let msg = self.signal(op);
        let stop = self.stop.clone();
        tauri::async_runtime::spawn(async move {
            if peer.send_envelope(&msg).await.is_err() {
                stop.store(true, Ordering::Release);
            }
        });
    }
}

#[derive(Default)]
pub struct Remote(Mutex<Option<Active>>);

fn source_id(value: &Value) -> Option<u64> {
    let raw = value.as_str()?;
    let id = raw.parse::<u64>().ok()?;
    (id != 0 && raw == id.to_string()).then_some(id)
}

fn admission(session: u64, peer: &PeerSession) -> Result<Admission, String> {
    let endpoint = endpoint_bytes(peer.remote_id()).map_err(|_| "Unknown endpoint")?;
    if session == 0 || !peer.permits(scope::MEDIA) {
        return Err("This connection does not allow media".into());
    }
    let call = CallIdentity { endpoint, session, generation: peer.generation() };
    Ok(Admission { call, can_control: peer.permits(scope::CONTROL) })
}

impl Remote {
    pub fn install(engine: &Engine) -> Arc<Self> {
        let remote = Arc::new(Self::default());
        assert!(engine.desktop.set(remote.clone()).is_ok());
        let weak = Arc::downgrade(&remote);
        tauri::async_runtime::spawn(async move {
            while let Some(remote) = weak.upgrade() {
                remote.tick();
                drop(remote);
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        });
        remote
    }

    fn tick(&self) {
        let mut slot = lock(&self.0);
        if let Some(active) = slot.as_mut() {
            if active.expired() {
                active.notify("stop");
                *slot = None;
            } else if matches!(active.mode, Mode::Hosting | Mode::Viewing) && active.pulse.elapsed() >= Duration::from_secs(2) {
                active.pulse = Instant::now();
                active.notify("pulse");
            }
        }
    }

    pub fn stop(&self) {
        if let Some(active) = lock(&self.0).take() {
            active.stop.store(true, Ordering::Release);
            active.notify("stop");
        }
    }

    fn offer(&self, session: u64, peer: PeerSession, display: Display, control: bool, audio: bool) -> Result<Value, String> {
        let grant = admission(session, &peer)?;
        if control && !grant.can_control {
            return Err("Enable Remote control for this device and reconnect first.".into());
        }
        let mut random = [0u8; 8];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut random).map_err(|_| "Cannot start sharing")?;
        let source = u64::from_le_bytes(random).max(1);
        let mut slot = lock(&self.0);
        if slot.is_some() {
            return Err("End the current desktop session first.".into());
        }
        let active = Active::new(session, peer, source, Mode::Offering(display), control, audio);
        let reply = active.state();
        active.notify("offer");
        *slot = Some(active);
        Ok(reply)
    }

    fn local(&self, action: &str, body: &Value) -> Result<Value, String> {
        let mut slot = lock(&self.0);
        if action == "status" {
            if let Some(active) = slot.as_mut().filter(|a| !a.expired()) {
                active.local = Instant::now();
                return Ok(active.state());
            }
            return Ok(Value::Null);
        }
        let active = slot
            .as_mut()
            .filter(|a| {
                !a.expired() && Some(a.source) == source_id(&body["source"]) && Some(a.session) == body["session"].as_u64()
            })
            .ok_or("Desktop sharing ended")?;
        match action {
            "fullscreen" if active.mode == Mode::Viewing => Ok(Value::Null),
            "stop" => {
                active.stop.store(true, Ordering::Release);
                active.notify("stop");
                *slot = None;
                Ok(Value::Null)
            }
            "accept" if active.mode == Mode::Invited => {
                active.mode = Mode::Viewing;
                active.remote = Instant::now();
                if active.audio && body["listen"] == true {
                    active.audio_out = Some(worker::playback(active.stop.clone()));
                }
                active.audio = active.audio_out.is_some();
                active.notify("accept");
                Ok(active.state())
            }
            _ => Err("This desktop action is unavailable".into()),
        }
    }

    async fn send_input(&self, body: &Value) -> Result<Value, String> {
        let (peer, message) = {
            let slot = lock(&self.0);
            let active = slot
                .as_ref()
                .filter(|a| {
                    a.mode == Mode::Viewing
                        && a.control
                        && !a.expired()
                        && Some(a.source) == source_id(&body["source"])
                        && Some(a.session) == body["session"].as_u64()
                })
                .ok_or("Remote control is not enabled")?;
            let mut payload = body["input"].clone();
            if !payload.is_object() {
                return Err("Invalid desktop input".into());
            }
            payload["control_id"] = json!(active.source.to_string());
            let event = DesktopEvent::decode(payload.to_string().as_bytes()).map_err(|_| "Unsupported input")?;
            let data = event.payload(std::env::consts::OS).map_err(|_| "Unsupported input")?;
            (active.peer.clone(), Envelope::new(MessageType::VoiceCallControl, data))
        };
        peer.send_envelope(&message).await.map_err(|_| "Could not send desktop input")?;
        Ok(Value::Null)
    }

    fn frame(&self, session: u64, source: &str) -> Vec<u8> {
        lock(&self.0)
            .as_mut()
            .filter(|a| a.session == session && source == a.source.to_string() && a.mode == Mode::Viewing && !a.expired())
            .map(|a| std::mem::take(&mut a.latest))
            .unwrap_or_default()
    }
}

impl DesktopReceiver for Remote {
    fn message(&self, session: u64, peer: &PeerSession, envelope: &Envelope) {
        let Ok(grant) = admission(session, peer) else {
            return;
        };
        let Some(source) = envelope.payload.get("control_id").and_then(source_id) else {
            return;
        };
        let signal = envelope.str_field("event") == Some("connect_desktop") && envelope.payload.get("v") == Some(&json!(1));
        let op = envelope.str_field("action");
        let mut slot = lock(&self.0);
        if signal && op == Some("offer") && slot.is_none() {
            let control = envelope.payload.get("control").and_then(Value::as_bool) == Some(true);
            let audio = envelope.payload.get("audio").and_then(Value::as_bool) == Some(true);
            *slot = Some(Active::new(session, peer.clone(), source, Mode::Invited, control, audio));
            return;
        }
        let Some(active) = slot.as_mut().filter(|a| {
            a.session == session
                && a.source == source
                && !a.expired()
                && a.peer.generation() == peer.generation()
                && a.peer.remote_id() == peer.remote_id()
        }) else {
            return;
        };
        if signal {
            match op {
                Some("stop") => *slot = None,
                Some("pulse") if matches!(active.mode, Mode::Hosting | Mode::Viewing) => active.remote = Instant::now(),
                Some("accept") => {
                    let Mode::Offering(display) = active.mode else {
                        return;
                    };
                    active.mode = Mode::Hosting;
                    active.remote = Instant::now();
                    active.audio &= envelope.payload.get("audio") == Some(&Value::Bool(true));
                    if active.control && grant.can_control {
                        active.input = Some(worker::input(active.stop.clone(), peer.clone(), grant, display, source));
                    }
                    worker::video(active.stop.clone(), peer.clone(), source, display);
                    if active.audio {
                        worker::audio(active.stop.clone(), peer.clone(), source);
                    }
                }
                _ => (),
            }
            return;
        }
        if active.mode != Mode::Hosting || !grant.can_control {
            return;
        }
        if let Some(tx) = &active.input {
            let received = Instant::now();
            let Ok(bytes) = serde_json::to_vec(&envelope.payload) else {
                return;
            };
            if !DesktopEvent::decode(&bytes).is_ok_and(|event| tx.try_send((received, event)).is_ok()) {
                active.stop.store(true, Ordering::Release);
            }
        }
    }

    fn media(&self, session: u64, frame: MediaFrame) {
        let h = frame.header;
        let mut slot = lock(&self.0);
        let Some(active) = slot.as_mut().filter(|a| {
            a.session == session
                && a.source == h.source_id
                && a.mode == Mode::Viewing
                && a.peer.generation() == h.generation
                && !a.expired()
        }) else {
            return;
        };
        match (h.kind, h.codec) {
            (MediaKind::Screen, Codec::ScreenJpeg)
                if h.sequence > active.sequence[0] && capture::valid_frame(&frame.data, h.width, h.height) =>
            {
                active.sequence[0] = h.sequence;
                active.latest = frame.data;
            }
            (MediaKind::SystemAudio, Codec::Pcm16)
                if h.sequence > active.sequence[1] && h.channels == 1 && h.duration_us == 20000 =>
            {
                if let Some(tx) = &active.audio_out
                    && let Some(pcm) = sound::from_pcm(&frame.data)
                {
                    active.sequence[1] = h.sequence;
                    let _ = tx.try_send(pcm);
                }
            }
            _ => (),
        }
    }
    fn closed(&self, session: u64) {
        let mut slot = lock(&self.0);
        if slot.as_ref().is_some_and(|a| a.session == session) {
            *slot = None;
        }
    }
}

#[tauri::command]
pub(super) async fn desktop_action(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Shared>,
    action: String,
    body: Value,
) -> Result<Value, String> {
    if window.label() != "main" || super::app_store_build() {
        return Err("Desktop sharing is unavailable here".into());
    }
    if action == "input" {
        return state.remote.send_input(&body).await;
    }
    if action == "fullscreen" {
        let enabled = body["enabled"].as_bool().ok_or("Choose a window mode")?;
        // Validate the local viewer before entering. Exiting must remain possible
        // after a disconnect. Never hold the session lock across a window call.
        if enabled {
            state.remote.local("fullscreen", &body)?;
        }
        window.set_fullscreen(enabled).map_err(|_| "Could not change the window mode")?;
        return Ok(Value::Null);
    }
    if action == "status" && body["checkWindow"] == true {
        let mut status = state.remote.local("status", &body)?;
        if status["mode"] == "viewing" {
            status["fullscreen"] = json!(window.is_fullscreen().unwrap_or(false));
        }
        return Ok(status);
    }
    if action == "displays" || action == "offer" {
        let (id, peer) = state
            .engine
            .session_for(body["peer"].as_str().ok_or("Choose a connected device")?)
            .filter(|(id, _)| Some(*id) == body["session"].as_u64())
            .ok_or("The device reconnected. Select it again.")?;
        let grant = admission(id, &peer)?;
        let displays = tokio::task::spawn_blocking(capture::displays).await.map_err(|_| "Could not list displays")??;
        if action == "displays" {
            let items: Vec<_> = displays
                .iter()
                .enumerate()
                .map(|(n, d)| {
                    let area = d.area;
                    let mut label = format!("Display {} ({} x {})", n + 1, area.width, area.height);
                    if displays.len() > 1 {
                        label.push_str(&format!(" at {}, {}", area.left, area.top));
                    }
                    json!({"id":d.token(),"label":label})
                })
                .collect();
            return Ok(json!({"items":items,"control":grant.can_control}));
        }
        if !window.is_visible().unwrap_or(false) || !window.is_focused().unwrap_or(false) {
            return Err("Keep this window active while sharing".into());
        }
        let display = displays.into_iter().find(|d| body["display"] == d.token()).ok_or("Select the display again")?;
        return state.remote.offer(id, peer, display, body["control"] == true, body["audio"] == true);
    }
    state.remote.local(&action, &body)
}

#[tauri::command]
pub(super) fn desktop_frame(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Shared>,
    session: u64,
    source: String,
) -> tauri::ipc::Response {
    tauri::ipc::Response::new(if window.label() == "main" { state.remote.frame(session, &source) } else { Vec::new() })
}
