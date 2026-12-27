// SPDX-License-Identifier: Apache-2.0

use cpal::{
    Device, Stream, StreamConfig,
    traits::{DeviceTrait, HostTrait, StreamTrait},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{Receiver, SyncSender, sync_channel},
};

pub const SAMPLES: usize = 960;
pub type Packet = [i16; SAMPLES];
const RATE: u32 = 48_000;
const QUEUE: usize = 5;

fn host() -> Result<cpal::Host, String> {
    #[cfg(target_os = "linux")]
    {
        cpal::host_from_id(cpal::HostId::PulseAudio).map_err(|_| "No PulseAudio-compatible sound server".into())
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(cpal::default_host())
    }
}

fn monitor() -> Result<(Device, StreamConfig), String> {
    let host = host()?;
    let output = host.default_output_device().ok_or("No default audio output")?;
    #[cfg(target_os = "linux")]
    {
        let id = output.id().map_err(|_| "Cannot identify the audio output")?;
        let expected = format!("{}.monitor", id.id());
        let source = host
            .input_devices()
            .map_err(|_| "Cannot enumerate audio monitors")?
            .find(|device| device.id().is_ok_and(|id| id.id() == expected))
            .ok_or("This sound server has no monitor for the default output")?;
        Ok((source, StreamConfig { channels: 2, sample_rate: RATE, buffer_size: cpal::BufferSize::Fixed(960) }))
    }
    #[cfg(not(target_os = "linux"))]
    {
        // CPAL opens an ordinary input on duplex devices. Never use an
        // input-capable endpoint or fall back to a default microphone.
        if output.supports_input() {
            return Err("Choose an output-only device for system audio".into());
        }
        #[cfg(target_os = "macos")]
        if !mac_loopback_supported() {
            return Err("System sound requires macOS 14.2 or newer".into());
        }
        let config = output.default_output_config().map_err(|_| "No audio output configuration")?.config();
        Ok((output, config))
    }
}

#[cfg(target_os = "macos")]
fn mac_loopback_supported() -> bool {
    let Ok(output) = std::process::Command::new("/usr/bin/sw_vers").arg("-productVersion").output() else {
        return false;
    };
    let version = String::from_utf8_lossy(&output.stdout);
    let mut parts = version.trim().split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    output.status.success() && (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (14, 2)
}

fn check(config: &StreamConfig) -> Result<(), String> {
    if !(1..=16).contains(&config.channels) || !(8000..=192_000).contains(&config.sample_rate) {
        return Err("Unsupported audio layout".into());
    }
    Ok(())
}

struct Packetizer {
    samples: Packet,
    pos: usize,
    phase: u32,
}

impl Packetizer {
    fn push(&mut self, data: &[f32], channels: usize, rate: u32, tx: &SyncSender<Packet>) {
        for frame in data.chunks_exact(channels) {
            let v = (frame.iter().sum::<f32>() / channels as f32).clamp(-1., 1.);
            self.phase += RATE;
            while self.phase >= rate {
                self.phase -= rate;
                self.samples[self.pos] = (v * 32767.).round() as i16;
                self.pos += 1;
                if self.pos == SAMPLES {
                    let _ = tx.try_send(self.samples);
                    self.pos = 0;
                }
            }
        }
    }
}

// WASAPI can report a gap and immediately deliver the next loopback packet.
// A missed buffer is recoverable. Keep failures such as device loss terminal.
fn stream_error(cancel: &AtomicBool, error: cpal::Error) {
    if error.kind() != cpal::ErrorKind::Xrun {
        cancel.store(true, Ordering::Release);
    }
}

// The audio callback never waits for the network and keeps at most 100 ms queued.
pub fn record(cancel: Arc<AtomicBool>) -> Result<(Stream, Receiver<Packet>), String> {
    let (device, config) = monitor()?;
    check(&config)?;
    let (tx, rx) = sync_channel(QUEUE);
    let mut packetizer = Packetizer { samples: [0; SAMPLES], pos: 0, phase: 0 };
    let rate = config.sample_rate;
    let channels = config.channels as usize;
    let stream = device
        .build_input_stream(
            config,
            move |data: &[f32], _| packetizer.push(data, channels, rate, &tx),
            move |error| stream_error(&cancel, error),
            Some(std::time::Duration::from_secs(2)),
        )
        .map_err(|_| "System audio capture failed. Check output format and permissions.")?;
    stream.play().map_err(|_| "Could not start audio capture")?;
    Ok((stream, rx))
}

#[cfg(target_os = "linux")]
fn playback_config(config: StreamConfig) -> StreamConfig {
    // PulseAudio may prefill two seconds with its defaults. Request one
    // 20 ms period at the device rate. CPAL double-buffers that period.
    StreamConfig { buffer_size: cpal::BufferSize::Fixed(config.sample_rate / 50), ..config }
}

pub fn play(cancel: Arc<AtomicBool>) -> Result<(Stream, SyncSender<Packet>), String> {
    let device = host()?.default_output_device().ok_or("No default output device")?;
    let config = device.default_output_config().map_err(|_| "Cannot configure audio output")?.config();
    check(&config)?;
    #[cfg(target_os = "linux")]
    let config = playback_config(config);
    let (tx, rx) = sync_channel(QUEUE);
    let mut current: Packet = [0; SAMPLES];
    let (mut index, mut phase) = (SAMPLES, 0);
    let rate = config.sample_rate;
    let channels = config.channels as usize;
    let stream = device
        .build_output_stream(
            config,
            move |data: &mut [f32], _| {
                for frame in data.chunks_exact_mut(channels) {
                    if index >= SAMPLES {
                        let Ok(next) = rx.try_recv() else {
                            frame.fill(0.);
                            continue;
                        };
                        current = next;
                        index -= SAMPLES;
                    }
                    frame.fill(f32::from(current[index]) / 32768.);
                    phase += RATE;
                    index += (phase / rate) as usize;
                    phase %= rate;
                }
            },
            move |error| stream_error(&cancel, error),
            Some(std::time::Duration::from_secs(2)),
        )
        .map_err(|_| "Could not open the audio output")?;
    stream.play().map_err(|_| "Could not start audio playback")?;
    Ok((stream, tx))
}

pub fn from_pcm(data: &[u8]) -> Option<Packet> {
    if data.len() != SAMPLES * 2 {
        return None;
    }
    Some(std::array::from_fn(|i| i16::from_le_bytes([data[2 * i], data[2 * i + 1]])))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missed_audio_buffer_preserves_the_share_but_device_loss_ends_it() {
        let cancel = AtomicBool::new(false);
        stream_error(&cancel, cpal::ErrorKind::Xrun.into());
        assert!(!cancel.load(Ordering::Acquire));
        stream_error(&cancel, cpal::ErrorKind::DeviceNotAvailable.into());
        assert!(cancel.load(Ordering::Acquire));
        stream_error(&cancel, cpal::ErrorKind::Xrun.into());
        assert!(cancel.load(Ordering::Acquire));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pulse_playback_uses_one_packet_period_at_the_device_rate() {
        for (rate, frames) in [(44_100, 882), (48_000, 960), (96_000, 1920)] {
            let device = StreamConfig { channels: 2, sample_rate: rate, buffer_size: cpal::BufferSize::Default };
            let stream = playback_config(device);
            assert_eq!(stream.buffer_size, cpal::BufferSize::Fixed(frames));
            assert_eq!((stream.channels, stream.sample_rate), (2, rate));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "Run scripts/test_desktop_audio.sh with a private null sink"]
    fn private_audio_round_trip() {
        use std::time::{Duration, Instant};
        let root = std::env::var("AUTOYOU_TEST_ROOT").unwrap();
        assert_eq!(std::env::var("PULSE_SERVER").unwrap(), format!("unix:{root}/run/pulse/native"));
        assert_eq!(host().unwrap().default_output_device().unwrap().id().unwrap().id(), "synthetic");
        assert_eq!(monitor().unwrap().0.id().unwrap().id(), "synthetic.monitor");
        let cancel = Arc::new(AtomicBool::new(false));
        let (_listen, rx) = record(cancel.clone()).unwrap();
        let (_play, tx) = play(cancel.clone()).unwrap();
        let mut signal = [0_i16; SAMPLES];
        signal[180..300].fill(2048);
        signal[300..420].fill(-2048);
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(6) && !cancel.load(Ordering::Acquire) {
            let _ = tx.try_send(signal);
            if let Ok(packet) = rx.recv_timeout(Duration::from_millis(20))
                && packet.iter().any(|&s| s > 1500)
                && packet.iter().any(|&s| s < -1500)
            {
                return;
            }
        }
        panic!("The private null sink did not return the test samples");
    }

    #[test]
    fn stereo_resampling_remains_bounded_and_round_trips() {
        let mut p = Packetizer { samples: [0; SAMPLES], pos: 0, phase: 0 };
        let (tx, rx) = sync_channel(QUEUE);
        let stereo = [0.25, 0.75].repeat(44100);
        p.push(&stereo, 2, 44100, &tx);
        let packets: Vec<_> = rx.try_iter().collect();
        assert_eq!(packets.len(), QUEUE);
        assert_eq!((p.phase, p.pos), (0, 0));
        let data: Vec<u8> = packets[0].iter().flat_map(|s| s.to_le_bytes()).collect();
        assert_eq!(from_pcm(&data), Some([16384; 960]));
        assert!(from_pcm(&data[1..]).is_none());
    }
}
