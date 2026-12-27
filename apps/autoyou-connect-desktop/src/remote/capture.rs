// SPDX-License-Identifier: Apache-2.0

use autoyou_connect_app::desktop::PixelRect;
use jpeg_encoder::{ColorType, Encoder};
use ring::digest;
use std::error::Error;

type Result<T> = std::result::Result<T, Box<dyn Error>>;
const MAX_PIXELS: u64 = 36_000_000;
pub const MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Display {
    pub id: u32,
    pub area: PixelRect,
}

impl Display {
    pub fn token(&self) -> String {
        let a = self.area;
        format!("{}:{}:{}:{}:{}", self.id, a.left, a.top, a.width, a.height)
    }

    pub fn encoded_size(&self) -> (u16, u16) {
        let a = self.area;
        let scale = (1600. / f64::from(a.width)).min(1000. / f64::from(a.height)).min(1.);
        (((f64::from(a.width) * scale).round() as u16).max(1), ((f64::from(a.height) * scale).round() as u16).max(1))
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use x11rb::{
        connection::Connection,
        protocol::{
            randr::ConnectionExt as _,
            xproto::{ConnectionExt as _, ImageFormat, ImageOrder},
        },
        rust_connection::RustConnection,
    };

    pub struct Source {
        conn: RustConnection,
        root: u32,
    }
    impl Source {
        pub fn open() -> Result<Self> {
            if std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var("XDG_SESSION_TYPE").is_ok_and(|s| s == "wayland") {
                return Err("Desktop hosting needs a native X11 session. In WSLg use the Windows app to share Windows.".into());
            }
            let (conn, idx) = x11rb::connect(None)?;
            let setup = conn.setup();
            let screen = &setup.roots[idx];
            let visual = screen.allowed_depths.iter().flat_map(|d| &d.visuals).find(|v| v.visual_id == screen.root_visual);
            if setup.image_byte_order != ImageOrder::LSB_FIRST
                || !matches!(screen.root_depth, 24 | 32)
                || !setup.pixmap_formats.iter().any(|f| f.depth == screen.root_depth && f.bits_per_pixel == 32)
                || visual.is_none_or(|v| (v.red_mask, v.green_mask, v.blue_mask) != (0xff0000, 0xff00, 0xff))
            {
                return Err("This X11 pixel format is unsupported".into());
            }
            let root = screen.root;
            Ok(Self { conn, root })
        }

        pub fn displays(&self) -> Result<Vec<Display>> {
            self.conn.randr_query_version(1, 5)?.reply()?;
            let monitors = self.conn.randr_get_monitors(self.root, true)?.reply()?.monitors;
            Ok(monitors
                .into_iter()
                .map(|m| Display {
                    id: m.name,
                    area: PixelRect { left: m.x.into(), top: m.y.into(), width: m.width.into(), height: m.height.into() },
                })
                .collect())
        }

        pub fn read(&self, selected: Display) -> Result<(Vec<u8>, u32, u32, bool)> {
            let a = selected.area;
            let image = self
                .conn
                .get_image(
                    ImageFormat::Z_PIXMAP,
                    self.root,
                    a.left.try_into()?,
                    a.top.try_into()?,
                    a.width.try_into()?,
                    a.height.try_into()?,
                    u32::MAX,
                )?
                .reply()?;
            Ok((image.data, a.width, a.height, true))
        }
    }
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
mod platform {
    use super::*;
    use xcap::Monitor;
    pub struct Source;
    fn display(m: &Monitor) -> Result<Display> {
        Ok(Display { id: m.id()?, area: PixelRect { left: m.x()?, top: m.y()?, width: m.width()?, height: m.height()? } })
    }

    impl Source {
        pub fn open() -> Result<Self> {
            Ok(Self)
        }
        pub fn displays(&self) -> Result<Vec<Display>> {
            Monitor::all()?.iter().map(display).collect()
        }
        pub fn read(&self, selected: Display) -> Result<(Vec<u8>, u32, u32, bool)> {
            for m in Monitor::all()? {
                if display(&m)? == selected {
                    let image = m.capture_image()?;
                    let (w, h) = image.dimensions();
                    return Ok((image.into_raw(), w, h, false));
                }
            }
            Err("Shared display is no longer available".into())
        }
    }
}

pub use platform::Source;

pub fn displays() -> std::result::Result<Vec<Display>, String> {
    let list = Source::open().and_then(|s| s.displays()).map_err(|e| e.to_string())?;
    let items: Vec<_> = list
        .into_iter()
        .filter(|d| {
            let a = d.area;
            a.width > 0
                && a.height > 0
                && a.width <= 16384
                && a.height <= 16384
                && u64::from(a.width) * u64::from(a.height) <= MAX_PIXELS
        })
        .collect();
    if items.is_empty() {
        return Err("No supported displays found. Check screen recording permission.".into());
    }
    Ok(items)
}

pub fn frame(source: &Source, selected: Display, previous: &mut Option<digest::Digest>) -> Result<Option<Vec<u8>>> {
    if !source.displays()?.contains(&selected) {
        return Err("The display layout changed".into());
    }
    let (pixels, width, height, bgr) = source.read(selected)?;
    if width == 0
        || height == 0
        || u64::from(width) * u64::from(height) > MAX_PIXELS
        || pixels.len() != width as usize * height as usize * 4
    {
        return Err("Unexpected display buffer".into());
    }
    if !source.displays()?.contains(&selected) {
        return Err("The display layout changed".into());
    }
    let (w, h) = selected.encoded_size();
    let (dw, dh) = (w as usize, h as usize);
    let mut scaled = Vec::new();
    let data = if (width, height) == (w.into(), h.into()) {
        pixels.as_slice()
    } else {
        scaled.reserve_exact(dw * dh * 4);
        for y in 0..dh {
            let row = y * height as usize / dh * width as usize;
            for x in 0..dw {
                let i = (row + x * width as usize / dw) * 4;
                scaled.extend_from_slice(&pixels[i..i + 4]);
            }
        }
        scaled.as_slice()
    };
    encode_changed(data, w, h, bgr, previous)
}

// Compare the scaled pixels before encoding a static screen. Remember 32
// bytes between captures, even for a large display.
fn encode_changed(data: &[u8], w: u16, h: u16, bgr: bool, previous: &mut Option<digest::Digest>) -> Result<Option<Vec<u8>>> {
    let fingerprint = digest::digest(&digest::SHA256, data);
    if previous.as_ref().is_some_and(|last| last.as_ref() == fingerprint.as_ref()) {
        return Ok(None);
    }
    let mut jpeg = Vec::with_capacity(w as usize * h as usize / 8);
    Encoder::new(&mut jpeg, 78).encode(data, w, h, if bgr { ColorType::Bgra } else { ColorType::Rgba })?;
    if jpeg.len() > MAX_BYTES {
        return Err("Desktop frame exceeds the size limit".into());
    }
    *previous = Some(fingerprint);
    Ok(Some(jpeg))
}

// Only admit the baseline, three-component JPEG emitted by this encoder.
// Check dimensions before handing bytes to the WebView's image decoder.
pub fn valid_frame(bytes: &[u8], width: u16, height: u16) -> bool {
    if bytes.len() > MAX_BYTES
        || width == 0
        || height == 0
        || width > 1600
        || height > 1000
        || !bytes.starts_with(&[0xff, 0xd8])
        || !bytes.ends_with(&[0xff, 0xd9])
    {
        return false;
    }
    let mut rest = &bytes[2..];
    let mut found = false;
    for _ in 0..32 {
        let [0xff, marker, hi, lo, ..] = rest else {
            return false;
        };
        let length = u16::from_be_bytes([*hi, *lo]) as usize;
        if length < 2 || length + 2 > rest.len() {
            return false;
        }
        match marker {
            0xc0 if !found && length == 17 && rest[4] == 8 && rest[9] == 3 => {
                if rest[5..7] != height.to_be_bytes() || rest[7..9] != width.to_be_bytes() {
                    return false;
                }
                found = true;
            }
            0xda => return found && length == 12 && rest.len() > length + 4,
            0xe0 | 0xdb | 0xc4 | 0xdd => (),
            _ => return false,
        }
        rest = &rest[length + 2..];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idle_desktop_skips_encoding_until_a_change_or_refresh() {
        let mut previous = None;
        let mut data = [0; 16 * 16 * 4];
        let first = encode_changed(&data, 16, 16, false, &mut previous).unwrap().unwrap();
        assert!(valid_frame(&first, 16, 16));
        assert!(encode_changed(&data, 16, 16, false, &mut previous).unwrap().is_none());
        data[0] = 255;
        assert!(encode_changed(&data, 16, 16, false, &mut previous).unwrap().is_some());
        previous = None;
        assert!(encode_changed(&data, 16, 16, false, &mut previous).unwrap().is_some());
    }

    #[test]
    fn validate_actual_encoded_dimensions_before_display() {
        let mut data = Vec::new();
        Encoder::new(&mut data, 78).encode(&[40; 11 * 17 * 4], 11, 17, ColorType::Bgra).unwrap();
        assert!(valid_frame(&data, 11, 17));
        assert!(!valid_frame(&data, 17, 11));
        for i in 0..data.len() {
            assert!(!valid_frame(&data[..i], 11, 17));
        }
        assert!(!valid_frame(&[0xff, 0xd8, 0xff, 0xc0, 0, 1, 0xff, 0xd9], 1, 1));
    }

    #[test]
    fn cap_both_landscape_and_portrait_frames() {
        let mut d = Display { id: 1, area: PixelRect { left: -3840, top: 0, width: 3840, height: 2160 } };
        assert_eq!(d.encoded_size(), (1600, 900));
        d.area.width = 1080;
        assert_eq!(d.encoded_size(), (500, 1000));
    }
}
