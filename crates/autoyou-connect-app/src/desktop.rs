// SPDX-License-Identifier: Apache-2.0

//! Platform-independent native desktop authorization and coordinate mapping.
//! This layer does not grant OS capture/input permission or install a backend.
//! Only the authenticated call dispatcher may construct an Admission. Never
//! construct one from the source/platform fields of an incoming JSON message.

use autoyou_connect::wire::desktop::{
    Button, ButtonPhase, ControlRequest, DesktopEvent, KeyPhase, KeyboardInput, Motion, PointerInput,
};
use std::time::{Duration, Instant};

// Existing iOS/Android desktop controls do not send an idle heartbeat. Match
// the Server's inactivity timeout so reading a screen does not end control.
const LEASE_LIFETIME: Duration = Duration::from_secs(10 * 60);
const MAX_INPUT_AGE: Duration = Duration::from_millis(200);

/// Installed only by the native application. Never forward control payloads
/// or captured pixels to the browser dashboard or the generic event log.
pub trait DesktopReceiver: Send + Sync {
    fn message(&self, session: u64, peer: &autoyou_connect::PeerSession, envelope: &autoyou_connect::wire::envelope::Envelope);
    fn media(&self, session: u64, frame: autoyou_connect::wire::media::MediaFrame);
    fn closed(&self, session: u64);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallIdentity {
    pub endpoint: [u8; 32],
    pub session: u64,
    pub generation: u64,
}

/// Derived from the authenticated call's permissions, never from a wire field.
#[derive(Debug, Clone, Copy)]
pub struct Admission {
    pub call: CallIdentity,
    pub can_control: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PixelRect {
    pub left: i32,
    pub top: i32,
    pub width: u32,
    pub height: u32,
}

impl PixelRect {
    fn valid(self) -> bool {
        self.width > 0
            && self.height > 0
            && self.width <= 32768
            && self.height <= 32768
            && self.left.checked_add(self.width as i32 - 1).is_some()
            && self.top.checked_add(self.height as i32 - 1).is_some()
    }
}

/// The captured monitor rectangle and its actual location in the video canvas.
/// Native coordinates are physical pixels, including negative monitor origins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScreenMapping {
    source_id: String,
    generation: u64,
    monitor: PixelRect,
    canvas_width: u32,
    canvas_height: u32,
    content: PixelRect,
}

impl ScreenMapping {
    pub fn new(
        source_id: String,
        generation: u64,
        monitor: PixelRect,
        canvas: (u32, u32),
        content: PixelRect,
    ) -> Result<Self, String> {
        if source_id.is_empty()
            || source_id.len() > 256
            || generation == 0
            || !monitor.valid()
            || !content.valid()
            || canvas.0 == 0
            || canvas.1 == 0
            || canvas.0 > 8192
            || canvas.1 > 8192
            || content.left < 0
            || content.top < 0
            || content.left as u32 + content.width > canvas.0
            || content.top as u32 + content.height > canvas.1
        {
            return Err("Invalid captured monitor geometry".into());
        }
        Ok(Self { source_id, generation, monitor, canvas_width: canvas.0, canvas_height: canvas.1, content })
    }

    pub fn source_id(&self) -> &str {
        &self.source_id
    }

    pub fn absolute(&self, x: f64, y: f64) -> Result<(i32, i32), String> {
        if !x.is_finite() || !y.is_finite() || !(0.0..=1.0).contains(&x) || !(0.0..=1.0).contains(&y) {
            return Err("Invalid screen coordinate".into());
        }
        let video_x = x * f64::from(self.canvas_width - 1);
        let video_y = y * f64::from(self.canvas_height - 1);
        let local_x = video_x - f64::from(self.content.left);
        let local_y = video_y - f64::from(self.content.top);
        if local_x < 0.0
            || local_y < 0.0
            || local_x > f64::from(self.content.width - 1)
            || local_y > f64::from(self.content.height - 1)
        {
            return Err("The input targets padding outside the captured monitor".into());
        }
        let unit_x = local_x / f64::from(self.content.width.saturating_sub(1).max(1));
        let unit_y = local_y / f64::from(self.content.height.saturating_sub(1).max(1));
        Ok((
            self.monitor.left + (unit_x * f64::from(self.monitor.width - 1)).round() as i32,
            self.monitor.top + (unit_y * f64::from(self.monitor.height - 1)).round() as i32,
        ))
    }

    fn relative(&self, dx: f64, dy: f64) -> (i32, i32) {
        ((dx * f64::from(self.monitor.width)).round() as i32, (dy * f64::from(self.monitor.height)).round() as i32)
    }
}

/// Undo the viewer's object-fit, pan and zoom before using the existing wire
/// coordinates. The content rectangle is measured after object-fit, before zoom.
pub fn viewer_coordinate(point: (f64, f64), content: (f64, f64, f64, f64), pan: (f64, f64), zoom: f64) -> Option<(f64, f64)> {
    let (left, top, width, height) = content;
    if ![point.0, point.1, left, top, width, height, pan.0, pan.1, zoom].iter().all(|v| v.is_finite())
        || width <= 0.0
        || height <= 0.0
        || !(0.25..=8.0).contains(&zoom)
    {
        return None;
    }
    let x = (point.0 - left - pan.0) / (width * zoom);
    let y = (point.1 - top - pan.1) / (height * zoom);
    ((0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y)).then_some((x, y))
}

#[derive(Debug, Clone, PartialEq)]
pub enum HostInput {
    Absolute(i32, i32),
    Relative(i32, i32),
    Button(Button, ButtonPhase),
    Scroll(f64, f64),
    Text(String),
    Key(String, KeyPhase),
}

/// Implementations must release every held key/button, including on Drop.
/// Native API failures are errors, never a successful-but-unapplied input.
pub trait NativeInput: Send {
    fn available(&self) -> bool;
    fn apply(&mut self, input: HostInput) -> Result<(), String>;
    /// Release held keys and modifiers without interrupting a pointer drag.
    /// A keyboard being hidden does not end the desktop control session.
    fn release_keyboard(&mut self) -> Result<(), String>;
    fn release_all(&mut self);
}

struct Lease {
    call: CallIdentity,
    control_id: String,
    source_generation: u64,
    expires: Instant,
}

pub struct ControlHost<B: NativeInput> {
    backend: B,
    source: Option<ScreenMapping>,
    local_consent: bool,
    lease: Option<Lease>,
}

impl<B: NativeInput> ControlHost<B> {
    pub fn new(backend: B) -> Self {
        Self { backend, source: None, local_consent: false, lease: None }
    }

    /// Call on capture stop, source/monitor change, resize or permission change.
    pub fn set_capture(&mut self, source: Option<ScreenMapping>, local_consent: bool) {
        if self.source != source || self.local_consent != local_consent {
            self.revoke();
        }
        self.source = source;
        self.local_consent = local_consent;
    }

    pub fn available(&self) -> bool {
        self.local_consent && self.source.is_some() && self.backend.available()
    }

    pub fn revoke(&mut self) {
        self.lease = None;
        self.backend.release_all();
    }

    pub fn disconnect(&mut self, call: CallIdentity) {
        if self.lease.as_ref().is_some_and(|lease| lease.call == call) {
            self.revoke();
        }
    }

    /// An expired controller must end the share on both sides, even when the
    /// guest sends no more input. An explicit stop leaves a view-only session.
    pub fn tick(&mut self, now: Instant) -> Result<(), String> {
        if self.lease.as_ref().is_some_and(|lease| now >= lease.expires) {
            self.revoke();
            return Err("Desktop control timed out".into());
        }
        if !self.available() {
            self.revoke();
            return Err("Desktop control is unavailable".into());
        }
        Ok(())
    }

    /// `received` is the local enqueue time, not a timestamp supplied by a peer.
    pub fn dispatch(
        &mut self,
        admission: Admission,
        event: &DesktopEvent,
        received: Instant,
        now: Instant,
    ) -> Result<(), String> {
        event.validate().map_err(|_| "Invalid desktop control message".to_string())?;
        self.tick(now)?;
        if !admission.can_control || admission.call.session == 0 || admission.call.generation == 0 {
            if self.lease.as_ref().is_some_and(|lease| lease.call == admission.call) {
                self.revoke();
            }
            return Err("Desktop control is not authorized or available".into());
        }
        if now.checked_duration_since(received).is_none_or(|age| age > MAX_INPUT_AGE) {
            // Discarding a queued key-up must not leave a real key held down.
            if self.lease.as_ref().is_some_and(|lease| lease.call == admission.call) {
                self.revoke();
            }
            return Err("Queued desktop input expired".into());
        }
        let source = self.source.as_ref().ok_or("There is no captured screen")?;
        if matches!(event, DesktopEvent::Control { request: ControlRequest::Start { .. }, .. }) {
            if self.lease.as_ref().is_some_and(|lease| lease.call != admission.call || lease.control_id != event.control_id()) {
                return Err("Another controller owns the captured screen".into());
            }
            self.lease = Some(Lease {
                call: admission.call,
                control_id: event.control_id().into(),
                source_generation: source.generation,
                expires: now + LEASE_LIFETIME,
            });
            return Ok(());
        }
        let authorized = self.lease.as_ref().is_some_and(|lease| {
            lease.call == admission.call && lease.control_id == event.control_id() && lease.source_generation == source.generation
        });
        if !authorized {
            return Err("There is no matching desktop control lease".into());
        }
        if matches!(event, DesktopEvent::Control { request: ControlRequest::Stop, .. }) {
            self.revoke();
            return Ok(());
        }
        let result = (|| match event {
            DesktopEvent::Pointer { input, .. } => match input {
                PointerInput::Move { motion: Motion::Absolute { x, y } } => {
                    let (x, y) = source.absolute(*x, *y)?;
                    self.backend.apply(HostInput::Absolute(x, y))
                }
                PointerInput::Move { motion: Motion::Relative { dx, dy } } => {
                    let (x, y) = source.relative(*dx, *dy);
                    self.backend.apply(HostInput::Relative(x, y))
                }
                PointerInput::Button { button, phase, x, y } => {
                    let positioned = if let (Some(x), Some(y)) = (x, y) {
                        let (x, y) = source.absolute(*x, *y)?;
                        self.backend.apply(HostInput::Absolute(x, y))
                    } else {
                        Ok(())
                    };
                    positioned.and_then(|()| self.backend.apply(HostInput::Button(*button, *phase)))
                }
                PointerInput::Scroll { dx, dy } => self.backend.apply(HostInput::Scroll(*dx, *dy)),
            },
            DesktopEvent::Keyboard { input, .. } => match input {
                KeyboardInput::Input { text } => self.backend.apply(HostInput::Text(text.clone())),
                KeyboardInput::Key { key, phase } => self.backend.apply(HostInput::Key(key.clone(), *phase)),
                KeyboardInput::Show | KeyboardInput::State { .. } => Ok(()),
                KeyboardInput::Hide => self.backend.release_keyboard(),
            },
            DesktopEvent::Control { .. } => unreachable!(),
        })();
        if result.is_err() {
            self.revoke();
        } else if let Some(lease) = &mut self.lease {
            lease.expires = now + LEASE_LIFETIME;
        }
        result
    }
}

impl<B: NativeInput> Drop for ControlHost<B> {
    fn drop(&mut self) {
        self.backend.release_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use autoyou_connect::wire::desktop::{DesktopMode, TouchMode};

    #[derive(Default)]
    struct RecordingInput {
        events: Vec<HostInput>,
        releases: usize,
        keyboard_releases: usize,
        fail: bool,
    }
    impl NativeInput for RecordingInput {
        fn available(&self) -> bool {
            true
        }
        fn apply(&mut self, input: HostInput) -> Result<(), String> {
            if self.fail {
                return Err("Synthetic native API failure".into());
            }
            self.events.push(input);
            Ok(())
        }
        fn release_all(&mut self) {
            self.releases += 1;
        }
        fn release_keyboard(&mut self) -> Result<(), String> {
            if self.fail {
                return Err("Synthetic keyboard release failure".into());
            }
            self.keyboard_releases += 1;
            Ok(())
        }
    }

    fn mapping(generation: u64) -> ScreenMapping {
        ScreenMapping::new(
            "synthetic-left-monitor".into(),
            generation,
            PixelRect { left: -1920, top: -200, width: 1920, height: 1080 },
            (1920, 1080),
            PixelRect { left: 0, top: 0, width: 1920, height: 1080 },
        )
        .unwrap()
    }
    fn admission() -> Admission {
        Admission { call: CallIdentity { endpoint: [7; 32], session: 1, generation: 1 }, can_control: true }
    }
    fn start() -> DesktopEvent {
        DesktopEvent::Control {
            control_id: "synthetic-control".into(),
            request: ControlRequest::Start { fullscreen: true, mode: DesktopMode::Desktop, touch_mode: TouchMode::Direct },
        }
    }
    fn key() -> DesktopEvent {
        DesktopEvent::Keyboard {
            control_id: "synthetic-control".into(),
            input: KeyboardInput::Key { key: "shift".into(), phase: KeyPhase::Down },
        }
    }
    fn host() -> ControlHost<RecordingInput> {
        let mut host = ControlHost::new(RecordingInput::default());
        host.set_capture(Some(mapping(1)), true);
        host
    }

    #[test]
    fn input_requires_local_consent_current_screen_and_exact_authenticated_call() {
        let now = Instant::now();
        let mut host = host();
        assert!(host.dispatch(admission(), &key(), now, now).is_err());
        host.dispatch(admission(), &start(), now, now).unwrap();
        let mut other = admission();
        other.call.endpoint = [8; 32];
        assert!(host.dispatch(other, &start(), now, now).is_err());
        assert!(host.dispatch(other, &key(), now, now).is_err());
        host.dispatch(admission(), &key(), now, now).unwrap();
        assert_eq!(host.backend.events.len(), 1);
        host.set_capture(Some(mapping(2)), true);
        assert!(host.dispatch(admission(), &key(), now, now).is_err());
        host.set_capture(Some(mapping(2)), false);
        assert!(host.dispatch(admission(), &start(), now, now).is_err());
    }

    #[test]
    fn expiry_disconnect_backend_failure_and_stale_keyup_release_all_input() {
        for failure in 0..5 {
            let now = Instant::now();
            let mut host = host();
            host.dispatch(admission(), &start(), now, now).unwrap();
            host.dispatch(admission(), &key(), now, now).unwrap();
            let releases = host.backend.releases;
            match failure {
                0 => assert!(host.tick(now + LEASE_LIFETIME).is_err()),
                1 => host.disconnect(admission().call),
                2 => {
                    host.backend.fail = true;
                    assert!(host.dispatch(admission(), &key(), now, now).is_err());
                }
                3 => {
                    assert!(host.dispatch(admission(), &key(), now, now + MAX_INPUT_AGE + Duration::from_millis(1)).is_err());
                }
                _ => {
                    let mut padded = mapping(1);
                    padded.content = PixelRect { left: 0, top: 60, width: 1920, height: 960 };
                    host.set_capture(Some(padded), true);
                    host.dispatch(admission(), &start(), now, now).unwrap();
                    let input = DesktopEvent::Pointer {
                        control_id: "synthetic-control".into(),
                        input: PointerInput::Button { button: Button::Left, phase: ButtonPhase::Up, x: Some(0.5), y: Some(0.0) },
                    };
                    assert!(host.dispatch(admission(), &input, now, now).is_err());
                }
            }
            assert!(host.lease.is_none());
            assert!(host.backend.releases > releases);
        }
    }

    #[test]
    fn hiding_the_mobile_keyboard_keeps_the_pointer_lease_and_drag() {
        let now = Instant::now();
        let mut host = host();
        host.dispatch(admission(), &start(), now, now).unwrap();
        host.dispatch(admission(), &key(), now, now).unwrap();
        let button = |phase| DesktopEvent::Pointer {
            control_id: "synthetic-control".into(),
            input: PointerInput::Button { button: Button::Left, phase, x: None, y: None },
        };
        host.dispatch(admission(), &button(ButtonPhase::Down), now, now).unwrap();
        let hide = DesktopEvent::Keyboard { control_id: "synthetic-control".into(), input: KeyboardInput::Hide };
        let mut other = admission();
        other.call.generation += 1;
        assert!(host.dispatch(other, &hide, now, now).is_err());
        assert_eq!(host.backend.keyboard_releases, 0);
        let releases = host.backend.releases;
        host.dispatch(admission(), &hide, now, now).unwrap();
        assert_eq!(host.backend.keyboard_releases, 1);
        assert_eq!(host.backend.releases, releases);
        host.dispatch(admission(), &button(ButtonPhase::Up), now, now).unwrap();
        assert_eq!(host.backend.events.last(), Some(&HostInput::Button(Button::Left, ButtonPhase::Up)));
        let stop = DesktopEvent::Control { control_id: "synthetic-control".into(), request: ControlRequest::Stop };
        host.dispatch(admission(), &stop, now, now).unwrap();
        assert_eq!(host.backend.releases, releases + 1);
        assert!(host.dispatch(admission(), &key(), now, now).is_err());
    }

    #[test]
    fn keyboard_release_failure_revokes_control_and_releases_all_input() {
        let now = Instant::now();
        let mut host = host();
        host.dispatch(admission(), &start(), now, now).unwrap();
        host.dispatch(admission(), &key(), now, now).unwrap();
        let releases = host.backend.releases;
        host.backend.fail = true;
        let hide = DesktopEvent::Keyboard { control_id: "synthetic-control".into(), input: KeyboardInput::Hide };
        assert!(host.dispatch(admission(), &hide, now, now).is_err());
        assert!(host.lease.is_none());
        assert_eq!(host.backend.releases, releases + 1);
    }

    #[test]
    fn mobile_control_survives_reading_and_renews_the_server_compatible_idle_timeout() {
        let now = Instant::now();
        let mut host = host();
        host.dispatch(admission(), &start(), now, now).unwrap();
        let resumed = now + Duration::from_secs(60);
        host.tick(resumed).unwrap();
        host.dispatch(admission(), &key(), resumed, resumed).unwrap();
        host.tick(now + LEASE_LIFETIME).unwrap();
        assert!(host.lease.is_some());
        assert!(host.tick(resumed + LEASE_LIFETIME).is_err());
        assert!(host.lease.is_none());
    }

    #[test]
    fn only_an_active_controller_times_out_and_late_start_cannot_renew_it() {
        let now = Instant::now();
        let mut host = host();
        host.tick(now + LEASE_LIFETIME).unwrap();
        let start_at = now + LEASE_LIFETIME;
        host.dispatch(admission(), &start(), start_at, start_at).unwrap();
        let stop = DesktopEvent::Control { control_id: "synthetic-control".into(), request: ControlRequest::Stop };
        host.dispatch(admission(), &stop, start_at, start_at).unwrap();
        let again = start_at + LEASE_LIFETIME;
        host.tick(again).unwrap();
        host.dispatch(admission(), &start(), again, again).unwrap();
        let deadline = again + LEASE_LIFETIME;
        assert!(host.dispatch(admission(), &start(), deadline, deadline).is_err());
        assert!(host.lease.is_none());
    }

    #[test]
    fn physical_multi_monitor_edges_padding_and_viewer_zoom_map_correctly() {
        let map = mapping(1);
        assert_eq!(map.absolute(0.0, 0.0).unwrap(), (-1920, -200));
        assert_eq!(map.absolute(1.0, 1.0).unwrap(), (-1, 879));
        let padded = ScreenMapping::new(
            "synthetic-monitor".into(),
            1,
            map.monitor,
            (1920, 1200),
            PixelRect { left: 0, top: 60, width: 1920, height: 1080 },
        )
        .unwrap();
        assert!(padded.absolute(0.5, 0.0).is_err());
        assert!(padded.absolute(f64::NAN, 0.5).is_err());
        assert_eq!(viewer_coordinate((400.0, 200.0), (100.0, 50.0, 400.0, 200.0), (-100.0, -50.0), 2.0), Some((0.5, 0.5)));
        assert!(viewer_coordinate((0.0, 0.0), (100.0, 50.0, 400.0, 200.0), (0.0, 0.0), 1.0).is_none());
    }
}
