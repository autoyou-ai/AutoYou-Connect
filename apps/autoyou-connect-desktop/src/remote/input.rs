// SPDX-License-Identifier: Apache-2.0

use autoyou_connect::wire::desktop::{Button, ButtonPhase, KeyPhase};
use autoyou_connect_app::desktop::{HostInput, NativeInput, PixelRect};
use enigo::{Axis, Direction, Enigo, Key, Keyboard, Mouse, Settings};

pub struct Device {
    os: Enigo,
    area: PixelRect,
    keys: Vec<Key>,
    buttons: Vec<enigo::Button>,
    scroll: [f64; 2],
}

fn key(name: &str) -> Result<Key, String> {
    Ok(match name.to_ascii_lowercase().as_str() {
        "shift" | "shiftleft" | "shiftright" => Key::Shift,
        "ctrl" | "control" | "controlleft" | "controlright" => Key::Control,
        "alt" | "option" | "altleft" | "altright" => Key::Alt,
        "meta" | "command" | "cmd" | "win" | "super" => Key::Meta,
        "enter" | "return" => Key::Return,
        "esc" | "escape" => Key::Escape,
        "backspace" => Key::Backspace,
        "tab" => Key::Tab,
        "space" | "spacebar" => Key::Space,
        "delete" | "del" => Key::Delete,
        "home" => Key::Home,
        "end" => Key::End,
        "pageup" | "page_up" => Key::PageUp,
        "pagedown" | "page_down" => Key::PageDown,
        "arrowdown" | "down" => Key::DownArrow,
        "arrowup" | "up" => Key::UpArrow,
        "arrowleft" | "left" => Key::LeftArrow,
        "arrowright" | "right" => Key::RightArrow,
        "f1" => Key::F1,
        "f2" => Key::F2,
        "f3" => Key::F3,
        "f4" => Key::F4,
        "f5" => Key::F5,
        "f6" => Key::F6,
        "f7" => Key::F7,
        "f8" => Key::F8,
        "f9" => Key::F9,
        "f10" => Key::F10,
        "f11" => Key::F11,
        "f12" => Key::F12,
        s if s.len() == 4 && s.starts_with("key") && s.as_bytes()[3].is_ascii_lowercase() => {
            Key::Unicode(s.as_bytes()[3] as char)
        }
        s if s.len() == 6 && s.starts_with("digit") && s.as_bytes()[5].is_ascii_digit() => Key::Unicode(s.as_bytes()[5] as char),
        _ if name.chars().count() == 1 && !name.chars().any(char::is_control) => {
            Key::Unicode(name.chars().next().ok_or("Missing key")?)
        }
        _ => return Err("Unsupported desktop key".into()),
    })
}

fn failure(_: enigo::InputError) -> String {
    "The system refused desktop input".into()
}

impl Device {
    pub fn open(area: PixelRect) -> Result<Self, String> {
        let os = Enigo::new(&Settings {
            open_prompt_to_get_permissions: false,
            linux_delay: 1,
            release_keys_when_dropped: true,
            ..Settings::default()
        })
        .map_err(|_| "Input unavailable. Check your system's accessibility permission.")?;
        Ok(Self { os, area, keys: Vec::new(), buttons: Vec::new(), scroll: [0.; 2] })
    }

    fn bounded(&self, x: i32, y: i32) -> (i32, i32) {
        let a = self.area;
        (x.clamp(a.left, a.left + (a.width as i32 - 1)), y.clamp(a.top, a.top + (a.height as i32 - 1)))
    }

    fn move_to(&mut self, x: i32, y: i32) -> Result<(), String> {
        let (x, y) = self.bounded(x, y);
        // Windows absolute SendInput normalizes against the primary display.
        // Use virtual desktop coordinates, including negative origins.
        #[cfg(target_os = "windows")]
        {
            winsafe::SetCursorPos(x, y).map_err(|_| "The system refused pointer movement".to_string())
        }
        #[cfg(not(target_os = "windows"))]
        {
            self.os.move_mouse(x, y, enigo::Coordinate::Abs).map_err(failure)
        }
    }

    fn check_pointer(&self) -> Result<(), String> {
        let (x, y) = self.os.location().map_err(failure)?;
        if self.bounded(x, y) != (x, y) {
            return Err("The pointer is outside the shared display".into());
        }
        Ok(())
    }

    fn keyboard(&mut self, k: Key, phase: KeyPhase) -> Result<(), String> {
        let held = self.keys.contains(&k);
        match phase {
            KeyPhase::Down if !held => {
                if self.keys.len() >= 32 {
                    return Err("Too many held keys".into());
                }
                self.keys.push(k);
                self.os.key(k, Direction::Press).map_err(failure)
            }
            KeyPhase::Up if held => {
                self.os.key(k, Direction::Release).map_err(failure)?;
                self.keys.retain(|v| *v != k);
                Ok(())
            }
            KeyPhase::Press if !held => {
                self.keyboard(k, KeyPhase::Down)?;
                self.keyboard(k, KeyPhase::Up)
            }
            _ => Ok(()),
        }
    }

    fn pointer(&mut self, b: enigo::Button, phase: ButtonPhase) -> Result<(), String> {
        let held = self.buttons.contains(&b);
        match phase {
            ButtonPhase::Down if !held => {
                self.check_pointer()?;
                self.buttons.push(b);
                self.os.button(b, Direction::Press).map_err(failure)
            }
            ButtonPhase::Up if held => {
                self.os.button(b, Direction::Release).map_err(failure)?;
                self.buttons.retain(|v| *v != b);
                Ok(())
            }
            ButtonPhase::Click | ButtonPhase::DoubleClick if !held => {
                for _ in 0..if phase == ButtonPhase::DoubleClick { 2 } else { 1 } {
                    self.pointer(b, ButtonPhase::Down)?;
                    self.pointer(b, ButtonPhase::Up)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
}
impl NativeInput for Device {
    fn available(&self) -> bool {
        true
    }
    fn apply(&mut self, event: HostInput) -> Result<(), String> {
        match event {
            HostInput::Absolute(x, y) => self.move_to(x, y),
            HostInput::Relative(dx, dy) => {
                let (x, y) = self.os.location().map_err(failure)?;
                self.move_to(x.saturating_add(dx), y.saturating_add(dy))
            }
            HostInput::Button(button, phase) => self.pointer(
                match button {
                    Button::Left => enigo::Button::Left,
                    Button::Right => enigo::Button::Right,
                    Button::Middle => enigo::Button::Middle,
                },
                phase,
            ),
            HostInput::Scroll(dx, dy) => {
                self.check_pointer()?;
                for (i, (delta, axis)) in [(dx, Axis::Horizontal), (dy, Axis::Vertical)].into_iter().enumerate() {
                    self.scroll[i] += delta;
                    let lines = self.scroll[i].trunc() as i32;
                    if lines != 0 {
                        self.os.scroll(lines, axis).map_err(failure)?;
                        self.scroll[i] -= f64::from(lines);
                    }
                }
                Ok(())
            }
            HostInput::Text(text) => self.os.text(&text).map_err(failure),
            HostInput::Key(name, phase) => self.keyboard(key(&name)?, phase),
        }
    }
    fn release_keyboard(&mut self) -> Result<(), String> {
        let mut failed = false;
        for k in self.keys.clone().into_iter().rev() {
            if self.keyboard(k, KeyPhase::Up).is_err() {
                failed = true;
            }
        }
        if failed { Err("Could not release all keys".into()) } else { Ok(()) }
    }
    fn release_all(&mut self) {
        let _ = self.release_keyboard();
        for b in self.buttons.clone().into_iter().rev() {
            let _ = self.pointer(b, ButtonPhase::Up);
        }
        self.scroll = [0.; 2];
    }
}
impl Drop for Device {
    fn drop(&mut self) {
        self.release_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn command_names_are_bounded_and_match_the_viewer() {
        assert_eq!(key("Ctrl").unwrap(), Key::Control);
        assert_eq!(key("ArrowLeft").unwrap(), Key::LeftArrow);
        assert_eq!(key("KeyQ").unwrap(), Key::Unicode('q'));
        assert!(key("Key?").is_err());
        assert!(key("Other(34)").is_err());
        assert!(key("\0").is_err());
    }
}
