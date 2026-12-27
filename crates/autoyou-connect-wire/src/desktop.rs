// SPDX-License-Identifier: Apache-2.0

//! Native desktop control messages carried by the existing voice_call_control channel.
//! Parsing does not authorize input. The host must bind these messages to an
//! authenticated call, local consent, and the current captured screen source.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MAX_DESKTOP_INPUT_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopMode {
    #[default]
    Desktop,
    Game,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TouchMode {
    #[default]
    Relative,
    Direct,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Button {
    Left,
    Right,
    Middle,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ButtonPhase {
    #[default]
    Click,
    DoubleClick,
    Down,
    Up,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyPhase {
    #[default]
    Press,
    Down,
    Up,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "coordinate_mode", rename_all = "snake_case")]
pub enum Motion {
    Absolute { x: f64, y: f64 },
    Relative { dx: f64, dy: f64 },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "input_type", rename_all = "snake_case")]
pub enum PointerInput {
    Move {
        #[serde(flatten)]
        motion: Motion,
    },
    Button {
        button: Button,
        #[serde(default)]
        phase: ButtonPhase,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        x: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        y: Option<f64>,
    },
    Scroll {
        #[serde(default)]
        dx: f64,
        #[serde(default)]
        dy: f64,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum KeyboardInput {
    Show,
    Hide,
    Input {
        text: String,
    },
    Key {
        key: String,
        #[serde(default)]
        phase: KeyPhase,
    },
    State {
        keyboard_state: KeyboardState,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyboardState {
    Visible,
    Hidden,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum ControlRequest {
    Start {
        fullscreen: bool,
        #[serde(default)]
        mode: DesktopMode,
        #[serde(default)]
        touch_mode: TouchMode,
    },
    Stop,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event")]
pub enum DesktopEvent {
    #[serde(rename = "remote_desktop_control")]
    Control {
        control_id: String,
        #[serde(flatten)]
        request: ControlRequest,
    },
    #[serde(rename = "remote_desktop_input")]
    Pointer {
        control_id: String,
        #[serde(flatten)]
        input: PointerInput,
    },
    #[serde(rename = "remote_desktop_keyboard")]
    Keyboard {
        control_id: String,
        #[serde(flatten)]
        input: KeyboardInput,
    },
}

fn bounded(value: f64, low: f64, high: f64) -> bool {
    value.is_finite() && (low..=high).contains(&value)
}

impl DesktopEvent {
    pub fn control_id(&self) -> &str {
        match self {
            Self::Control { control_id, .. } | Self::Pointer { control_id, .. } | Self::Keyboard { control_id, .. } => control_id,
        }
    }

    pub fn validate(&self) -> Result<(), crate::ProtocolError> {
        let id = self.control_id();
        let valid = !id.trim().is_empty()
            && id.len() <= 128
            && !id.chars().any(char::is_control)
            && match self {
                Self::Control { request: ControlRequest::Start { fullscreen, .. }, .. } => *fullscreen,
                Self::Control { .. } => true,
                Self::Pointer { input, .. } => match input {
                    PointerInput::Move { motion: Motion::Absolute { x, y } } => bounded(*x, 0.0, 1.0) && bounded(*y, 0.0, 1.0),
                    PointerInput::Move { motion: Motion::Relative { dx, dy } } => {
                        bounded(*dx, -0.5, 0.5) && bounded(*dy, -0.5, 0.5)
                    }
                    PointerInput::Button { x, y, .. } => match (x, y) {
                        (None, None) => true,
                        (Some(x), Some(y)) => bounded(*x, 0.0, 1.0) && bounded(*y, 0.0, 1.0),
                        _ => false,
                    },
                    PointerInput::Scroll { dx, dy } => {
                        bounded(*dx, -100.0, 100.0) && bounded(*dy, -100.0, 100.0) && (dx.abs() >= 0.001 || dy.abs() >= 0.001)
                    }
                },
                Self::Keyboard { input, .. } => match input {
                    KeyboardInput::Input { text } => {
                        !text.is_empty()
                            && text.chars().count() <= 256
                            && !text.chars().any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t' | '\u{8}'))
                    }
                    KeyboardInput::Key { key, .. } => {
                        !key.trim().is_empty() && key.len() <= 64 && !key.chars().any(char::is_control)
                    }
                    _ => true,
                },
            };
        if valid { Ok(()) } else { Err(crate::ProtocolError::InvalidFrame) }
    }

    /// Bound JSON before allocation and accept the existing mobile event names.
    pub fn decode(bytes: &[u8]) -> Result<Self, crate::ProtocolError> {
        if bytes.len() > MAX_DESKTOP_INPUT_BYTES {
            return Err(crate::ProtocolError::InvalidFrame);
        }
        let mut event: Self = serde_json::from_slice(bytes).map_err(|_| crate::ProtocolError::InvalidFrame)?;
        if let Self::Keyboard { input: KeyboardInput::Input { text }, .. } = &mut event {
            *text = text.replace("\r\n", "\n").replace('\r', "\n");
        }
        event.validate()?;
        Ok(event)
    }

    /// Metadata matches the existing mobile and native desktop call-control
    /// discriminators. This metadata is routing information, not authority.
    pub fn payload(&self, platform: &str) -> Result<Value, crate::ProtocolError> {
        self.validate()?;
        let source = match platform {
            "ios" | "android" | "chrome" => "autoyou_lite",
            "windows" | "macos" | "linux" => "autoyou_desktop",
            _ => return Err(crate::ProtocolError::InvalidFrame),
        };
        let mut payload = serde_json::to_value(self).map_err(|_| crate::ProtocolError::InvalidFrame)?;
        payload["source"] = Value::String(source.into());
        payload["platform"] = Value::String(platform.into());
        Ok(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn mobile_messages_decode_and_serialize_without_a_protocol_fork() {
        for payload in [
            json!({"event":"remote_desktop_control","action":"start","control_id":"synthetic-control","fullscreen":true,"source":"autoyou_lite","platform":"android"}),
            json!({"event":"remote_desktop_input","input_type":"move","coordinate_mode":"relative","control_id":"synthetic-control","dx":0.1,"dy":-0.1}),
            json!({"event":"remote_desktop_input","input_type":"button","control_id":"synthetic-control","button":"left","phase":"down","x":0.2,"y":0.8}),
            json!({"event":"remote_desktop_keyboard","action":"key","control_id":"synthetic-control","key":"shift","phase":"up"}),
        ] {
            let event = DesktopEvent::decode(&serde_json::to_vec(&payload).unwrap()).unwrap();
            let outgoing = event.payload("ios").unwrap();
            assert_eq!(outgoing["event"], payload["event"]);
            assert_eq!(outgoing["source"], "autoyou_lite");
            assert_eq!(DesktopEvent::decode(&serde_json::to_vec(&outgoing).unwrap()).unwrap(), event);
        }
    }

    #[test]
    fn malformed_or_unbounded_input_never_reaches_a_native_backend() {
        for payload in [
            json!({"event":"remote_desktop_control","action":"start","control_id":"s","fullscreen":false}),
            json!({"event":"remote_desktop_input","input_type":"move","coordinate_mode":"absolute","control_id":"s","x":-1.0,"y":0.0}),
            json!({"event":"remote_desktop_input","input_type":"button","control_id":"s","button":"left","x":0.3}),
            json!({"event":"remote_desktop_input","input_type":"scroll","control_id":"s","dx":0,"dy":0}),
            json!({"event":"remote_desktop_keyboard","action":"input","control_id":"s","text":"x".repeat(257)}),
            json!({"event":"remote_desktop_keyboard","action":"input","control_id":"s","text":"x\u{1b}"}),
        ] {
            assert!(DesktopEvent::decode(&serde_json::to_vec(&payload).unwrap()).is_err());
        }
        assert!(DesktopEvent::decode(&vec![b' '; MAX_DESKTOP_INPUT_BYTES + 1]).is_err());
    }

    #[test]
    fn native_and_mobile_routing_matches_the_current_server_discriminator() {
        let event = DesktopEvent::Control { control_id: "synthetic-control".into(), request: ControlRequest::Stop };
        for platform in ["windows", "macos", "linux", "ios", "android", "chrome"] {
            let payload = event.payload(platform).unwrap();
            let source = payload["source"].as_str().unwrap();
            assert!(
                (source == "autoyou_lite" && ["ios", "android", "chrome"].contains(&platform))
                    || (source == "autoyou_desktop" && ["macos", "windows", "linux"].contains(&platform))
            );
        }
        assert!(event.payload("unknown-platform").is_err());
    }
}
