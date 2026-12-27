// SPDX-License-Identifier: Apache-2.0

use super::{
    capture::{self, Display},
    input::Device,
    sound,
};
use autoyou_connect::{
    PeerSession,
    wire::{
        desktop::DesktopEvent,
        media::{Codec, MediaFrame, MediaHeader, MediaKind},
        scope,
    },
};
use autoyou_connect_app::desktop::{Admission, ControlHost, PixelRect, ScreenMapping};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};

pub type Input = (Instant, DesktopEvent);
type Stop = Arc<AtomicBool>;

pub fn run(stop: Stop, work: impl FnOnce() -> Result<(), String> + Send + 'static) {
    let token = stop.clone();
    let result = thread::Builder::new().name("connect-desktop".into()).spawn(move || {
        struct Guard(Stop);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let _guard = Guard(token);
        if let Err(reason) = work() {
            tracing::warn!("Desktop sharing stopped: {reason}");
        }
    });
    if result.is_err() {
        stop.store(true, Ordering::Release);
    }
}

pub fn input(stop: Stop, peer: PeerSession, admission: Admission, display: Display, source: u64) -> SyncSender<Input> {
    let (tx, rx) = mpsc::sync_channel::<Input>(32);
    run(stop.clone(), move || {
        let mut control = ControlHost::new(Device::open(display.area)?);
        let (width, height) = display.encoded_size();
        let rect = PixelRect { left: 0, top: 0, width: width.into(), height: height.into() };
        let mapping = ScreenMapping::new(display.token(), source, display.area, (width.into(), height.into()), rect)?;
        control.set_capture(Some(mapping), true);
        while !stop.load(Ordering::Acquire) && peer.permits(scope::CONTROL) && peer.permits(scope::MEDIA) {
            match rx.recv_timeout(Duration::from_millis(40)) {
                Ok((at, event)) => {
                    if stop.load(Ordering::Acquire) || !peer.permits(scope::CONTROL) {
                        break;
                    }
                    control.dispatch(admission, &event, at, Instant::now())?;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => control.tick(Instant::now())?,
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        Ok(())
    });
    tx
}

struct Sender {
    peer: PeerSession,
    source: u64,
    runtime: tokio::runtime::Handle,
    started: Instant,
    sequence: u64,
}

impl Sender {
    fn new(peer: PeerSession, source: u64) -> Self {
        Self { peer, source, runtime: tokio::runtime::Handle::current(), started: Instant::now(), sequence: 0 }
    }

    fn send(&mut self, size: Option<(u16, u16)>, data: Vec<u8>) -> Result<(), String> {
        if !self.peer.permits(scope::MEDIA) {
            return Err("Media permission ended".into());
        }
        let (kind, codec, width, height, channels, duration_us) = match size {
            Some((w, h)) => (MediaKind::Screen, Codec::ScreenJpeg, w, h, 0, 100_000),
            None => (MediaKind::SystemAudio, Codec::Pcm16, 0, 0, 1, 20_000),
        };
        self.sequence += 1;
        let frame = MediaFrame {
            header: MediaHeader {
                kind,
                codec,
                width,
                height,
                channels,
                duration_us,
                keyframe: size.is_some(),
                length: data.len(),
                sequence: self.sequence,
                source_id: self.source,
                generation: self.peer.generation(),
                authorization_epoch: 0,
                timestamp_us: self.started.elapsed().as_micros() as u64,
            },
            data,
        };
        let max_age = Duration::from_millis(if size.is_some() { 300 } else { 70 });
        match self.runtime.block_on(self.peer.send_media(frame, max_age)) {
            Ok(()) | Err(autoyou_connect::ConnectError::Link(autoyou_connect::core::LinkError::Expired)) => Ok(()),
            Err(_) => Err("The desktop connection ended".into()),
        }
    }
}

pub fn video(stop: Stop, peer: PeerSession, source: u64, display: Display) {
    let mut sender = Sender::new(peer, source);
    run(stop.clone(), move || {
        let input = capture::Source::open().map_err(|e| e.to_string())?;
        let mut last = None;
        let mut last_sent = Instant::now();
        while !stop.load(Ordering::Acquire) && sender.peer.permits(scope::MEDIA) {
            let now = Instant::now();
            if last_sent.elapsed() >= Duration::from_secs(2) {
                last = None;
            }
            let jpeg = capture::frame(&input, display, &mut last).map_err(|e| e.to_string())?;
            if stop.load(Ordering::Acquire) {
                break;
            }
            if let Some(jpeg) = jpeg {
                sender.send(Some(display.encoded_size()), jpeg)?;
                last_sent = Instant::now();
            }
            let interval = if last_sent.elapsed() >= Duration::from_millis(500) { 175 } else { 100 };
            thread::sleep(Duration::from_millis(interval).saturating_sub(now.elapsed()));
        }
        Ok(())
    });
}

pub fn audio(stop: Stop, peer: PeerSession, source: u64) {
    let mut sender = Sender::new(peer, source);
    run(stop.clone(), move || {
        let (_stream, rx) = sound::record(stop.clone())?;
        while !stop.load(Ordering::Acquire) && sender.peer.permits(scope::MEDIA) {
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(samples) if !stop.load(Ordering::Acquire) => {
                    sender.send(None, samples.iter().flat_map(|s| s.to_le_bytes()).collect())?;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => (),
                _ => break,
            }
        }
        Ok(())
    });
}

pub fn playback(stop: Stop) -> SyncSender<sound::Packet> {
    let (tx, rx): (SyncSender<sound::Packet>, Receiver<_>) = mpsc::sync_channel(2);
    run(stop.clone(), move || {
        let (_stream, output) = sound::play(stop.clone())?;
        while !stop.load(Ordering::Acquire) {
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(samples) => {
                    let _ = output.try_send(samples);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => (),
                _ => break,
            }
        }
        Ok(())
    });
    tx
}
